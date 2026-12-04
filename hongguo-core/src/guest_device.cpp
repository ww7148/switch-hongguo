// SPDX-License-Identifier: GPL-3.0-only
//
// 匿名设备注册的实现。参见 guest_device.hpp。
//
// 请求形态（对照 openhongguo client.go loadOrRegister）：
//   POST https://log5-applog-lq.fqnovel.com/service/2/device_register/?req_id=<uuid>&tt_data=a
//   Content-Type: application/octet-stream;tt-data=a
//   body = TTEncrypt(gzip({"magic_tag":"ss_app_log","header":{...},"_gen_time":ms}))
#include "hongguo/guest_device.hpp"

#include <algorithm>
#include <cstdio>
#include <ctime>
#include <random>
#include <stdexcept>

#include <nlohmann/json.hpp>

#include "hongguo/aes.hpp"
#include "hongguo/digest.hpp"
#include "hongguo/vendor.hpp"
#include "hongguo/vendor_v5.hpp"

namespace hongguo {
namespace {

using Json = nlohmann::json;

// 注册报文用的机型与版本（与 openhongguo DefaultDevice / VersionCode 一致）。
constexpr const char* kRegVersionCode = "73932";
constexpr const char* kRegVersionName = "7.3.9.32";
constexpr const char* kRegChannel = "xiaomi_8662_64";
constexpr const char* kRegModel = "23127PN0CC";
constexpr const char* kRegBrand = "Xiaomi";
constexpr const char* kRegOsVersion = "14";
constexpr const char* kRegOsApi = "34";
constexpr const char* kRegBuild = "UKQ1.230804.001";
constexpr const char* kRegResolution = "1200*2670";

std::string randomHexBytes(int count, std::mt19937_64& rng) {
  static const char* kHex = "0123456789abcdef";
  std::string out;
  out.reserve(count * 2);
  for (int i = 0; i < count * 2; ++i) out.push_back(kHex[rng() & 15]);
  return out;
}

std::string randomUuid(std::mt19937_64& rng) {
  static const char* kHex = "0123456789abcdef";
  static const char* kVariant = "89ab";
  std::string b[16];
  for (int i = 0; i < 16; ++i) b[i] = std::string{kHex[rng() & 15], kHex[(rng() >> 4) & 15]};
  b[6] = std::string{"4"} + b[6].substr(1);              // version 4
  b[8] = std::string{kVariant[rng() & 3]} + b[8].substr(1);  // variant
  return b[0] + b[1] + b[2] + b[3] + "-" + b[4] + b[5] + "-" + b[6] + b[7] + "-" +
         b[8] + b[9] + "-" + b[10] + b[11] + b[12] + b[13] + b[14] + b[15];
}

// ---- gzip（stored 模式）----
// 不依赖 zlib：注册体很小，stored 块足够。服务端只要求是合法 gzip 流。
uint32_t crc32Of(const Bytes& data) {
  uint32_t crc = 0xffffffffu;
  for (uint8_t byte : data) {
    crc ^= byte;
    for (int k = 0; k < 8; ++k) {
      crc = (crc >> 1) ^ (0xedb88320u & (~((crc & 1) - 1)));
    }
  }
  return ~crc;
}

Bytes gzipStored(const Bytes& data) {
  Bytes out;
  // 头：magic, CM=8 deflate, FLG=0, MTIME=0, XFL=0, OS=255(unknown)
  const uint8_t header[10] = {0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff};
  out.insert(out.end(), header, header + 10);
  size_t off = 0;
  if (data.empty()) {
    const uint8_t block[5] = {0x01, 0x00, 0x00, 0x00, 0xff};
    out.insert(out.end(), block, block + 5);
  } else {
    while (off < data.size()) {
      const size_t chunk = std::min<size_t>(65535, data.size() - off);
      const bool final = (off + chunk >= data.size());
      out.push_back(final ? 0x01 : 0x00);
      out.push_back(static_cast<uint8_t>(chunk & 0xff));
      out.push_back(static_cast<uint8_t>((chunk >> 8) & 0xff));
      out.push_back(static_cast<uint8_t>(~chunk & 0xff));
      out.push_back(static_cast<uint8_t>((~chunk >> 8) & 0xff));
      out.insert(out.end(), data.begin() + off, data.begin() + off + chunk);
      off += chunk;
    }
  }
  const uint32_t crc = crc32Of(data);
  for (int i = 0; i < 4; ++i) out.push_back(static_cast<uint8_t>((crc >> (8 * i)) & 0xff));
  const uint32_t isize = static_cast<uint32_t>(data.size());
  for (int i = 0; i < 4; ++i) out.push_back(static_cast<uint8_t>((isize >> (8 * i)) & 0xff));
  return out;
}

// ---- TTEncrypt 信封（tt_encrypt.go 的纯算法还原）----
Bytes ttEncrypt(const Bytes& input) {
  Bytes prefix = fromHex(std::string(vendor_v5::kTtEncryptPrefixHex));
  Bytes constant = fromHex(std::string(vendor_v5::kTtEncryptConstantHex));
  const Bytes prefixHash = sha512(prefix);
  Bytes keyIvSource = prefixHash;
  keyIvSource.insert(keyIvSource.end(), constant.begin(), constant.end());
  const Bytes keyIv = sha512(keyIvSource);
  const Bytes key(keyIv.begin(), keyIv.begin() + 16);
  const Bytes iv(keyIv.begin() + 16, keyIv.begin() + 32);

  const Bytes digest = sha512(input);
  Bytes plain = digest;
  plain.insert(plain.end(), input.begin(), input.end());
  const size_t padding = 16 - (plain.size() % 16);
  plain.insert(plain.end(), static_cast<size_t>(padding), static_cast<uint8_t>(padding));

  Bytes cipher = aes128CbcEncrypt(key, iv, plain);
  Bytes out;
  const uint8_t magic[6] = {0x74, 0x63, 0x05, 0x10, 0x00, 0x00};
  out.insert(out.end(), magic, magic + 6);
  out.insert(out.end(), prefix.begin(), prefix.end());
  out.insert(out.end(), cipher.begin(), cipher.end());
  return out;
}

Bytes toBytes(const std::string& text) { return Bytes(text.begin(), text.end()); }

std::string headerJson(const GuestProfile& profile, int64_t genMillis) {
  const int64_t oaidTime = genMillis - 200;
  Json header;
  header["display_name"] = "红果免费短剧";
  header["update_version_code"] = 73932;
  header["manifest_version_code"] = 73932;
  header["app_version_minor"] = kRegVersionName;
  header["aid"] = 8662;
  header["channel"] = kRegChannel;
  header["package"] = "com.phoenix.read";
  header["app_version"] = kRegVersionName;
  header["version_code"] = 73932;
  header["os"] = "Android";
  header["os_version"] = kRegOsVersion;
  header["os_api"] = 34;
  header["device_model"] = kRegModel;
  header["device_brand"] = kRegBrand;
  header["device_manufacturer"] = kRegBrand;
  header["cpu_abi"] = "arm64-v8a";
  header["language"] = "zh";
  header["timezone"] = 8;
  header["access"] = "wifi";
  header["region"] = "CN";
  header["tz_name"] = "Asia/Shanghai";
  header["tz_offset"] = 28800;
  header["cdid"] = profile.cdid;
  header["openudid"] = profile.openudid;
  header["clientudid"] = profile.clientudid;
  header["ipv6_list"] = Json::array();
  header["sim_serial_number"] = Json::array();
  header["oaid"] = Json{
      {"req_id", profile.oaid},
      {"hw_id_version_code", "0"},
      {"take_ms", "6"},
      {"is_track_limited", "false"},
      {"query_times", "1"},
      {"id", profile.oaid},
      {"time", std::to_string(oaidTime)},
  };
  header["oaid_may_support"] = true;
  header["req_id"] = profile.reqId;
  header["device_platform"] = "android";
  header["guest_mode"] = 0;
  header["is_system_app"] = 0;
  header["sdk_flavor"] = "china";
  header["device_id"] = "0";
  header["install_id"] = "0";

  Json payload;
  payload["magic_tag"] = "ss_app_log";
  payload["header"] = header;
  payload["_gen_time"] = genMillis;
  return payload.dump();
}

std::string extractCookieValue(const HttpResponse& response, const std::string& name) {
  for (const auto& head : response.headers) {
    if (head.first != "Set-Cookie" && head.first != "set-cookie") continue;
    const size_t at = head.second.find(name + "=");
    if (at == std::string::npos) continue;
    const size_t valueAt = at + name.size() + 1;
    const size_t end = head.second.find(';', valueAt);
    return head.second.substr(valueAt, end == std::string::npos ? std::string::npos : end - valueAt);
  }
  return {};
}

// 注册响应里的 device_id / install_id 可能是字符串也可能是数字（超出 int53 的
// 整数用数字字面量下发）。ohg 的 Go 版为此用了 flexString —— C++ 移植时丢了
// 这层兼容，value(key, "") 遇到数字字段直接抛 type_error.302。
std::string flexString(const Json& root, const char* key) {
  const auto it = root.find(key);
  if (it == root.end() || it->is_null()) return {};
  if (it->is_string()) return it->get<std::string>();
  if (it->is_number_unsigned()) return std::to_string(it->get<uint64_t>());
  if (it->is_number()) return std::to_string(it->get<int64_t>());
  return {};
}

}  // namespace

std::string GuestProfile::cookie() const {
  return "passport_csrf_token=; passport_csrf_token_default=; store-region=" + storeRegion +
         "; store-region-src=" + storeRegionSrc + "; install_id=" + installId +
         (ttReq.empty() ? "" : "; ttreq=" + ttReq);
}

std::optional<GuestProfile> loadGuestProfile(const std::string& path) {
  if (path.empty()) return std::nullopt;
  std::FILE* file = std::fopen(path.c_str(), "rb");
  if (!file) return std::nullopt;
  std::string blob;
  char buffer[4096];
  size_t got = 0;
  while ((got = std::fread(buffer, 1, sizeof(buffer), file)) > 0) {
    blob.append(buffer, got);
  }
  std::fclose(file);
  try {
    const Json root = Json::parse(blob);
    GuestProfile profile;
    profile.cdid = root.value("cdid", "");
    profile.openudid = root.value("openudid", "");
    profile.clientudid = root.value("clientudid", "");
    profile.oaid = root.value("oaid_id", "");
    profile.reqId = root.value("req_id", "");
    profile.deviceId = root.value("device_id_str", "");
    profile.installId = root.value("install_id_str", "");
    profile.ttReq = root.value("ttreq", "");
    profile.storeRegion = root.value("store_region", "");
    profile.storeRegionSrc = root.value("store_region_src", "");
    if (!profile.valid()) return std::nullopt;
    return profile;
  } catch (...) {
    return std::nullopt;
  }
}

bool saveGuestProfile(const std::string& path, const GuestProfile& profile) {
  if (path.empty()) return false;
  Json root;
  root["cdid"] = profile.cdid;
  root["openudid"] = profile.openudid;
  root["clientudid"] = profile.clientudid;
  root["oaid_id"] = profile.oaid;
  root["req_id"] = profile.reqId;
  root["device_id_str"] = profile.deviceId;
  root["install_id_str"] = profile.installId;
  root["ttreq"] = profile.ttReq;
  root["store_region"] = profile.storeRegion;
  root["store_region_src"] = profile.storeRegionSrc;
  root["created_at"] = static_cast<int64_t>(std::time(nullptr));
  std::FILE* file = std::fopen(path.c_str(), "wb");
  if (!file) return false;
  const std::string blob = root.dump();
  const bool ok = std::fwrite(blob.data(), 1, blob.size(), file) == blob.size();
  std::fclose(file);
  return ok;
}

GuestProfile registerGuestDevice(Http& http) {
  std::mt19937_64 rng(static_cast<uint64_t>(std::time(nullptr)) * 6364136223846793005ULL +
                       reinterpret_cast<uintptr_t>(&http));

  GuestProfile profile;
  profile.cdid = randomUuid(rng);
  profile.openudid = randomHexBytes(8, rng);
  profile.clientudid = randomUuid(rng);
  profile.oaid = randomUuid(rng);
  profile.reqId = randomUuid(rng);

  const int64_t nowMillis = static_cast<int64_t>(std::time(nullptr)) * 1000;
  const std::string plain = headerJson(profile, nowMillis);
  const Bytes gz = gzipStored(toBytes(plain));
  const Bytes body = ttEncrypt(gz);
  if (body.size() < 6 || body[0] != 0x74 || body[1] != 0x63) {
    throw std::runtime_error("注册信封异常");
  }

  const std::string url = std::string(vendor_v5::kRegisterHost) +
                          "/service/2/device_register/?req_id=" + profile.reqId + "&tt_data=a";
  const HeaderList headers = {
      {"User-Agent", std::string(vendor_v5::kAppUserAgent)},
      {"Content-Type", "application/octet-stream;tt-data=a"},
      {"log-encode-type", "gzip"},
      {"sdk-version", "2"},
      {"passport-sdk-version", "5051452"},
      {"x-vc-bdturing-sdk-version", "4.0.3.cn"},
      {"x-ss-dp", "8662"},
      {"X-SS-STUB", md5HexUpper(body)},
  };
  const HttpResponse response = http.post(url, headers, body);
  const std::string text(response.body.begin(), response.body.end());
  if (response.status != 200 || text.empty()) {
    throw std::runtime_error("注册端点不可用（HTTP " + std::to_string(response.status) + "）");
  }

  Json root;
  try {
    root = Json::parse(text);
  } catch (...) {
    throw std::runtime_error("注册响应不是 JSON");
  }
  profile.deviceId = flexString(root, "device_id_str");
  if (profile.deviceId.empty()) profile.deviceId = flexString(root, "device_id");
  profile.installId = flexString(root, "install_id_str");
  if (profile.installId.empty()) profile.installId = flexString(root, "install_id");
  profile.ttReq = extractCookieValue(response, "ttreq");
  profile.storeRegion = extractCookieValue(response, "store-region");
  profile.storeRegionSrc = extractCookieValue(response, "store-region-src");
  if (!profile.valid() || profile.installId.empty() || profile.installId == "0") {
    throw std::runtime_error("注册未返回匿名身份（可能触发风控）");
  }
  return profile;
}

GuestProfile ensureGuestProfile(Http& http, const std::string& path) {
  if (auto existing = loadGuestProfile(path)) return *existing;
  GuestProfile profile = registerGuestDevice(http);
  saveGuestProfile(path, profile);
  return profile;
}

GuestProfile defaultGuestProfile() {
  GuestProfile profile;
  profile.cdid = "cb96b23d-2306-4980-8e6b-0a0b67d7c748";
  profile.openudid = "0f1e2d3c4b5a6978";
  profile.deviceId = "1298940121329920";
  profile.installId = "1298940121579776";
  profile.ttReq = "1$dcd40e8bb9bf2274c97547e8fe8ce82ffc43a042";
  profile.storeRegion = "cn-zj";
  profile.storeRegionSrc = "did";
  return profile;
}

}  // namespace hongguo
