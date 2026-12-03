// SPDX-License-Identifier: GPL-3.0-only
//
// V5 播放签名链的官方向量对拍（openhongguo-signer 从 libmetasec_ml.so
// v04.10.03 固定时钟与随机数导出的黄金值）。
//
// 覆盖三段：
//   f13_v5.txt   —— f13 票据（16 变体全部 tail + 变体 5/12 的完整 head）
//   headers_v5.tsv —— x-helios
//   medusa_v5.tsv  —— x-medusa（模拟器布局 + Status=377，含全部中间熵）
#include "harness.hpp"
#include "hongguo/bytes.hpp"
#include "hongguo/digest.hpp"
#include "hongguo/signer_v5.hpp"

#include <cstdint>
#include <stdexcept>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

using namespace hongguo;
using Json = nlohmann::json;

namespace {

uint32_t readLe32(const Bytes& data, size_t at) {
  return static_cast<uint32_t>(data[at]) | (static_cast<uint32_t>(data[at + 1]) << 8) |
         (static_cast<uint32_t>(data[at + 2]) << 16) |
         (static_cast<uint32_t>(data[at + 3]) << 24);
}

// f13_v5.txt 是冒号分隔（rawHex:variant:want），不走 tsv()
std::vector<std::vector<std::string>> colonRows(const std::string& name) {
  const std::string blob = hgtest::vectorFile(name);
  std::vector<std::vector<std::string>> out;
  size_t at = 0;
  while (at < blob.size()) {
    size_t end = blob.find('\n', at);
    if (end == std::string::npos) end = blob.size();
    const std::string line = blob.substr(at, end - at);
    at = end + 1;
    if (line.empty() || line[0] == '#') continue;
    std::vector<std::string> cols;
    size_t cursor = 0;
    while (true) {
      const size_t sep = line.find(':', cursor);
      if (sep == std::string::npos) {
        cols.push_back(line.substr(cursor));
        break;
      }
      cols.push_back(line.substr(cursor, sep - cursor));
      cursor = sep + 1;
    }
    out.push_back(std::move(cols));
  }
  return out;
}

}  // namespace

// f13：raw(52B)=querySm3(32)+bodyMd5(16)+ts(4 LE)；行格式 rawHex:variant:want(40B hex)
HG_TEST(f13_v5_official_vectors) {
  const auto rows = colonRows("f13_v5.txt");
  HG_CHECK(rows.size() >= 300);

  int headChecked = 0, tailChecked = 0;
  for (const auto& row : rows) {
    HG_CHECK(row.size() == 3);
    const Bytes raw = fromHex(row[0]);
    HG_CHECK(raw.size() == 52);
    const std::string& variant = row[1];
    const std::string& want = row[2];
    HG_CHECK(want.size() == 40);

    // tail 只依赖 head：16 个变体的 360 行全部对拍
    const Bytes head = fromHex(want.substr(0, 32));
    const std::string gotTail = toHex(f13V5TailForTest(head));
    if (gotTail == want.substr(32)) ++tailChecked;

    // head 只实现了变体 5/12（与 Go f13V5Supported 一致），其余行跳过
    if (variant != "5" && variant != "12") continue;

    const Bytes querySm3(raw.begin(), raw.begin() + 32);
    const Bytes bodyMd5(raw.begin() + 32, raw.begin() + 48);
    const uint32_t ts = readLe32(raw, 48);
    Bytes got;
    HG_CHECK(f13V5TicketForTest(querySm3, bodyMd5, ts, got));
    HG_CHECK_EQ(toHex(got), want);
    ++headChecked;
  }
  // 向量文件：变体 5 有 60 行、变体 12 有 20 行
  HG_CHECK_EQ(headChecked, 80);
  HG_CHECK_EQ(tailChecked, static_cast<int>(rows.size()));
}

// helios：headers_v5.tsv 的列 = url, body, ts, x-gorgon, x-helios
HG_TEST(helios_v5_official_vectors) {
  const auto rows = hgtest::tsv("headers_v5.tsv");
  HG_CHECK_EQ(rows.size(), static_cast<size_t>(8));
  for (const auto& row : rows) {
    HG_CHECK(row.size() == 5);
    const uint32_t ts = static_cast<uint32_t>(std::stoul(row[2]));
    const Bytes decoded = fromBase64(row[4]);
    HG_CHECK(decoded.size() > 4);
    // 随机数在头的前 4 字节（LE），与 Go 的生成侧相同
    const uint32_t random = readLe32(decoded, 0);
    HG_CHECK_EQ(heliosV5ForTest(ts, random), row[4]);
  }
}

// medusa：medusa_v5.tsv 的列 = url, bodyHex(-), ts, device_id, envJSON, rndJSON, x-medusa
HG_TEST(medusa_v5_official_vectors) {
  const auto rows = hgtest::tsv("medusa_v5.tsv");
  HG_CHECK_EQ(rows.size(), static_cast<size_t>(8));
  for (const auto& row : rows) {
    HG_CHECK(row.size() == 7);
    const std::string& url = row[0];
    const std::string& bodyHex = row[1];
    const uint32_t ts = static_cast<uint32_t>(std::stoul(row[2]));
    const std::string& deviceId = row[3];
    const Json env = Json::parse(row[4]);
    const Json rnd = Json::parse(row[5]);

    const size_t questionAt = url.find('?');
    HG_CHECK(questionAt != std::string::npos);
    const std::string query = url.substr(questionAt + 1);
    const Bytes body = bodyHex == "-" ? Bytes{} : fromHex(bodyHex);

    MedusaVectorEnv vectorEnv;
    vectorEnv.launchMillis = env.at("LaunchMillis").get<int64_t>();
    vectorEnv.pid = env.at("PID").get<int64_t>();
    vectorEnv.ppid = env.at("PPID").get<int64_t>();
    vectorEnv.clock18 = env.at("Clock18").get<int64_t>();
    vectorEnv.clock19 = env.at("Clock19").get<int64_t>();
    vectorEnv.clock20 = env.at("Clock20").get<int64_t>();
    vectorEnv.channel = env.at("Channel").get<std::string>();
    vectorEnv.unH = env.at("UnH").get<int64_t>();
    vectorEnv.sts = env.at("Sts").get<int64_t>();
    vectorEnv.fkd = env.at("Fkd").get<int64_t>();
    vectorEnv.pd = env.at("Pd").get<int64_t>();
    vectorEnv.lp = env.at("Lp").get<std::string>();
    vectorEnv.fl = env.at("Fl").get<std::string>();
    vectorEnv.status = 377;  // 向量生成侧固定为模拟器状态

    const std::string got = medusaV5VectorForTest(
        query, deviceId, body, ts, vectorEnv,
        rnd.at("Message").get<uint32_t>(), rnd.at("Key").get<uint32_t>(),
        rnd.at("Packed").get<uint32_t>());
    HG_CHECK_EQ(got, row[6]);
  }
}
