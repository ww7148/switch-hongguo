// SPDX-License-Identifier: GPL-3.0-only
//
// 移植自 hongguoTV 的 ContentRepository.kt。
// 这里只做"取数据 + 映射字段"，不做任何播放与解密 —— 那是 stream_reader 的事。
#include "hongguo/content_repo.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <random>
#include <regex>
#include <set>
#include <thread>

#include "hongguo/media_crypto.hpp"
#include "hongguo/signer_v5.hpp"
#include "hongguo/vendor.hpp"
#include "hongguo/vendor_v5.hpp"

namespace hongguo {
namespace {

using Json = nlohmann::json;

constexpr int kMaxPage = 100;

// play-info 是网站自己的接口（不是 App 接口），签名用不上，但 UA 要像浏览器。
constexpr const char* kWebUserAgent =
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/131.0.0.0 Safari/537.36";

// 真机上没有 stderr 可看，关键决策落一份文本日志到 SD 卡（与 guest 档案同目录）。
// hbmenu 启动 nro 时的 cwd 不保证是 nro 所在目录，Switch 上直接用绝对路径。
// 排查"为什么还是 5 集 / 播放失败"时直接拉这个文件。
const char* storageDir() {
#ifdef __SWITCH__
  return "sdmc:/switch/";
#else
  return "";
#endif
}

void debugLog(const std::string& message) {
  const std::string path = std::string(storageDir()) + "hongguo_debug.log";
  std::FILE* file = std::fopen(path.c_str(), "a");
  if (!file) return;
  const int64_t now = std::chrono::duration_cast<std::chrono::seconds>(
                          std::chrono::system_clock::now().time_since_epoch())
                          .count();
  std::fprintf(file, "[%lld] %s\n", static_cast<long long>(now), message.c_str());
  std::fclose(file);
}

// 解析 play-info 给出的闭区间文本，如 "0-1276" 或 "1657-5934"。
// 格式不对时保持原值不动 —— 宁可后续报"区间异常"，也不要把 0 当成合法偏移。
void parseRange(const std::string& text, int64_t& end) {
  const size_t dash = text.find('-');
  if (dash == std::string::npos) return;
  try {
    end = std::stoll(text.substr(dash + 1));
  } catch (...) {
  }
}

void parseRange(const std::string& text, int64_t& start, int64_t& end) {
  const size_t dash = text.find('-');
  if (dash == std::string::npos) return;
  try {
    start = std::stoll(text.substr(0, dash));
    end = std::stoll(text.substr(dash + 1));
  } catch (...) {
  }
}

std::string trim(const std::string& value) {
  const size_t begin = value.find_first_not_of(" \t\r\n");
  if (begin == std::string::npos) return {};
  const size_t end = value.find_last_not_of(" \t\r\n");
  return value.substr(begin, end - begin + 1);
}

// 对应 Kotlin 的 JSONObject.str(key)：null 视为空串，其余取字符串形式并 trim。
std::string jstr(const Json& object, const std::string& key) {
  if (!object.is_object()) return {};
  const auto it = object.find(key);
  if (it == object.end() || it->is_null()) return {};
  if (it->is_string()) return trim(it->get<std::string>());
  if (it->is_boolean()) return it->get<bool>() ? "true" : "false";
  if (it->is_number_integer()) return std::to_string(it->get<int64_t>());
  if (it->is_number_unsigned()) return std::to_string(it->get<uint64_t>());
  if (it->is_number_float()) {
    char buffer[32];
    std::snprintf(buffer, sizeof(buffer), "%g", it->get<double>());
    return trim(buffer);
  }
  return {};
}

int jint(const Json& object, const std::string& key, int fallback = 0) {
  if (!object.is_object()) return fallback;
  const auto it = object.find(key);
  if (it == object.end() || it->is_null()) return fallback;
  if (it->is_number_integer()) return static_cast<int>(it->get<int64_t>());
  if (it->is_number_unsigned()) return static_cast<int>(it->get<uint64_t>());
  if (it->is_number_float()) return static_cast<int>(it->get<double>());
  if (it->is_string()) {
    try {
      return std::stoi(it->get<std::string>());
    } catch (...) {
      return fallback;
    }
  }
  return fallback;
}

bool jbool(const Json& object, const std::string& key, bool fallback = false) {
  if (!object.is_object()) return fallback;
  const auto it = object.find(key);
  if (it == object.end() || it->is_null()) return fallback;
  if (it->is_boolean()) return it->get<bool>();
  return fallback;
}

const Json* jobj(const Json& object, const std::string& key) {
  if (!object.is_object()) return nullptr;
  const auto it = object.find(key);
  if (it == object.end() || !it->is_object()) return nullptr;
  return &(*it);
}

const Json* jarr(const Json& object, const std::string& key) {
  if (!object.is_object()) return nullptr;
  const auto it = object.find(key);
  if (it == object.end() || !it->is_array()) return nullptr;
  return &(*it);
}

// 对应 Kotlin 的 cleanUrl：还原被转义的斜杠与 & 。
std::string cleanUrl(std::string value) {
  struct Replacement {
    const char* from;
    const char* to;
    bool ignoreCase;
  };
  static const Replacement kRules[] = {
      {"\\/", "/", false}, {"\\u002F", "/", true},
      {"\\u0026", "&", false}, {"&amp;", "&", false}};
  for (const auto& rule : kRules) {
    const std::string from(rule.from);
    const std::string to(rule.to);
    if (!rule.ignoreCase) {
      size_t at = 0;
      while ((at = value.find(from, at)) != std::string::npos) {
        value.replace(at, from.size(), to);
        at += to.size();
      }
      continue;
    }
    // 大小写不敏感替换
    std::string lower = value;
    for (char& ch : lower) ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
    std::string lowerFrom = from;
    for (char& ch : lowerFrom) ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
    size_t at = 0;
    while ((at = lower.find(lowerFrom, at)) != std::string::npos) {
      value.replace(at, from.size(), to);
      lower.replace(at, from.size(), to);
      at += to.size();
    }
  }
  return value;
}

bool isSeriesId(const std::string& id) {
  if (id.empty() || id.size() > 30) return false;
  for (const char ch : id) {
    if (ch < '0' || ch > '9') return false;
  }
  return true;
}

// 2026-11 网页版改版：分集 ID 从纯数字 item_id 改为 v1_ 开头的字符串 token
// （例：v1_ah-ettTpIyvkFO0RXU9DDVBmetc）。play-info 接口实测兼容两种格式，
// 因此校验放宽为「纯数字 或 v1_ token」。
bool isEpisodeId(const std::string& id) {
  if (isSeriesId(id)) return true;
  if (id.size() < 4 || id.size() > 64) return false;
  if (id.compare(0, 3, "v1_") != 0) return false;
  for (size_t i = 3; i < id.size(); ++i) {
    const char ch = id[i];
    const bool ok = (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') ||
                    (ch >= '0' && ch <= '9') || ch == '-' || ch == '_';
    if (!ok) return false;
  }
  return true;
}

const Json& videoData(const Json& item) {
  const Json* nested = jobj(item, "video_data");
  return nested ? *nested : item;
}

// 对应 Kotlin 的 card()
Series card(const Json& item) {
  const Json& source = videoData(item);
  const int count = [&] {
    const int direct = jint(source, "episode_cnt", -1);
    if (direct >= 0) return direct;
    const Json* info = jobj(source, "series_episode_info");
    return info ? jint(*info, "episode_cnt", 0) : 0;
  }();

  const Json* tags = jarr(source, "tags");
  if (!tags) tags = jarr(source, "category_list");

  std::string title = jstr(source, "series_name");
  if (title.empty()) {
    title = jstr(source, "series_title");
    if (title.empty()) title = jstr(item, "name");
  }

  std::string badge = jstr(source, "episode_right_text");
  if (badge.empty() && count > 0) badge = "全 " + std::to_string(count) + " 集";

  std::string tagText;
  if (tags) {
    const size_t take = std::min<size_t>(tags->size(), 5);
    for (size_t i = 0; i < take; ++i) {
      if (i != 0) tagText += " · ";
      const Json& tag = (*tags)[i];
      if (tag.is_object()) {
        tagText += jstr(tag, "name");
      } else if (tag.is_string()) {
        tagText += trim(tag.get<std::string>());
      }
    }
  }

  Series out;
  out.id = jstr(source, "series_id");
  out.title = title;
  out.cover = cleanUrl(jstr(source, "series_cover"));
  out.description = jstr(source, "series_intro");
  out.badge = badge;
  out.tags = tagText;
  return out;
}

// 去掉 id 非法或标题为空的条目，并按 id 去重。
std::vector<Series> valid(const std::vector<Series>& rows) {
  std::vector<Series> out;
  std::set<std::string> seen;
  for (const Series& row : rows) {
    if (!isSeriesId(row.id) || trim(row.title).empty()) continue;
    if (!seen.insert(row.id).second) continue;
    out.push_back(row);
  }
  return out;
}

// 设备指纹 → 有序请求参数
QueryValues deviceValues() {
  QueryValues out;
  out.reserve(vendor::kDeviceCount);
  for (size_t i = 0; i < vendor::kDeviceCount; ++i) {
    out.emplace_back(std::string(vendor::kDevice[i].key),
                     std::string(vendor::kDevice[i].value));
  }
  return out;
}

// gzip 尾部的 CRC32（与 guest_device.cpp 各持一份小实现，避免为一个函数开接口）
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

// V5 播放头的辅助值：毫秒时间戳（与 Signer 的 clock 同源）与 31 位随机数。
int64_t signerClockMillis() {
  return std::chrono::duration_cast<std::chrono::milliseconds>(
             std::chrono::system_clock::now().time_since_epoch())
      .count();
}

int64_t readingRandom() {
  static std::mt19937 rng{std::random_device{}()};
  return static_cast<int64_t>(rng() & 0x7fffffffu);
}

// 播放请求体用的 gzip（stored 模式）。不依赖 zlib：体很小，stored 块就是合法
// gzip 流，服务端原样解压。签名与发送必须是同一份字节。
Bytes gzipStored(const Bytes& data) {
  Bytes out;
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
  const auto push32 = [&out](uint32_t value) {
    for (int i = 0; i < 4; ++i) out.push_back(static_cast<uint8_t>((value >> (8 * i)) & 0xff));
  };
  push32(crc32Of(data));
  push32(static_cast<uint32_t>(data.size()));
  return out;
}

// 有序列值对：已存在的键就地覆盖，新键追加 —— 与 Kotlin 的 LinkedHashMap 语义一致。
class OrderedValues {
 public:
  void set(const std::string& key, const std::string& value) {
    for (auto& item : items_) {
      if (item.first == key) {
        item.second = value;
        return;
      }
    }
    items_.emplace_back(key, value);
  }
  const QueryValues& items() const { return items_; }

 private:
  QueryValues items_;
};

// 合并请求头：后者按名覆盖前者（大小写不敏感），对应 OkHttp 的 .header() 语义。
HeaderList mergeHeaders(const HeaderList& base, const HeaderList& override) {
  auto same = [](const std::string& a, const std::string& b) {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i) {
      if (std::tolower(static_cast<unsigned char>(a[i])) !=
          std::tolower(static_cast<unsigned char>(b[i]))) {
        return false;
      }
    }
    return true;
  };
  HeaderList out;
  for (const auto& item : base) {
    bool shadowed = false;
    for (const auto& other : override) {
      if (same(item.first, other.first)) {
        shadowed = true;
        break;
      }
    }
    if (!shadowed) out.push_back(item);
  }
  for (const auto& item : override) out.push_back(item);
  return out;
}

// 读取 HTML 属性值中的实体引用

// ---------------------------------------------------------- 排行榜 HTML 解析
//
// 榜单页的数据**不在 JSON 里**：loaderData 的 content 是空的，
// 真正的内容由客户端脚本解析，服务端只渲染成 HTML。
// 而且脚本标签里的 routerDataFnName 两个榜还不一样（真人榜 "p"、漫剧榜 "s"），
// 靠它判断并不可靠。所以直接读渲染好的 <article>。
//
// 元素上的 class 名带随机哈希后缀（pc-title-LHxn_J），因此一律按前缀匹配。

std::string stripTags(const std::string& html) {
  std::string out;
  bool inTag = false;
  for (const char ch : html) {
    if (ch == '<') {
      inTag = true;
    } else if (ch == '>') {
      inTag = false;
    } else if (!inTag) {
      out.push_back(ch);
    }
  }
  return trim(out);
}

// 取第一个匹配 <tag ...class="prefix...">TEXT</tag> 里的 TEXT
std::string textByClass(const std::string& html, const std::string& tag,
                        const std::string& classPrefix) {
  const std::regex pattern("<" + tag + "[^>]*class=\"" + classPrefix + "[^\"]*\"[^>]*>(.*?)</" +
                           tag + ">");
  std::smatch match;
  if (std::regex_search(html, match, pattern)) return stripTags(match[1].str());
  return {};
}

std::string decodeBasicEntities(std::string value) {
  struct Entity { const char* from; const char* to; };
  static const Entity kEntities[] = {{"&amp;", "&"}, {"&lt;", "<"}, {"&gt;", ">"},
                                     {"&quot;", "\""}, {"&#39;", "'"}, {"&apos;", "'"}};
  for (const auto& entity : kEntities) {
    const std::string from(entity.from);
    const std::string to(entity.to);
    size_t at = 0;
    while ((at = value.find(from, at)) != std::string::npos) {
      value.replace(at, from.size(), to);
      at += to.size();
    }
  }
  return value;
}

// 从一段 <article> 里抠出一部剧
bool parseRankArticle(const std::string& segment, Series& out, RankPosition& position) {
  static const std::regex kId("aria-labelledby=\"rank-title-(\\d+)\"");
  std::smatch match;
  if (!std::regex_search(segment, match, kId)) return false;
  out.id = match[1].str();

  // 标题：<h2 id="rank-title-N" class="pc-title-...">标题</h2>
  const std::regex kTitle("id=\"rank-title-" + out.id + "\"[^>]*>(.*?)</h2>");
  if (std::regex_search(segment, match, kTitle)) {
    out.title = decodeBasicEntities(stripTags(match[1].str()));
  }
  if (out.title.empty()) return false;

  // 封面：<img class="pc-cover-..." src="...">
  const std::regex kCover("<img[^>]*class=\"pc-cover-[^\"]*\"[^>]*src=\"([^\"]+)\"");
  if (std::regex_search(segment, match, kCover)) out.cover = match[1].str();
  if (out.cover.empty()) {
    const std::regex kAnyImg("<img[^>]*src=\"(https://[^\"]+novel-pic[^\"]*)\"");
    if (std::regex_search(segment, match, kAnyImg)) out.cover = match[1].str();
  }

  // 热度：<p class="pc-metrics-...">...</p>（内含 svg，需要剥标签）
  out.badge = textByClass(segment, "p", "pc-metrics-");

  // 名次：<span class="pc-badge-number-...">1</span>
  const std::regex kRank("class=\"pc-badge-number-[^\"]*\">(\\d+)<");
  if (std::regex_search(segment, match, kRank)) {
    position.rank = std::stoi(match[1].str());
  }
  position.heat = out.badge;

  // 题材：<p class="pc-categories-..."><span>爱情</span>...</p>
  const std::string categories = textByClass(segment, "p", "pc-categories-");
  // textByClass 会把多个 <span> 连在一起，用 · 分隔更好读
  out.tags = categories;

  if (out.badge.empty() && position.rank) {
    out.badge = "No." + std::to_string(*position.rank);
  }
  return true;
}

}  // namespace

std::string toString(ContentType type) {
  return type == ContentType::Comic ? "comic" : "short";
}

std::string toSlug(Category category) {
  switch (category) {
    case Category::ComicDrama: return "comic-drama";
    case Category::AiDrama:    return "ai-drama";
    case Category::RealDrama:
    default:                   return "real-drama";
  }
}

std::string toLabel(Category category) {
  switch (category) {
    case Category::ComicDrama: return "漫剧";
    case Category::AiDrama:    return "AI 剧";
    case Category::RealDrama:
    default:                   return "短剧";
  }
}

bool hasRanking(Category category) { return category != Category::AiDrama; }

// ------------------------------------------------------ _ROUTER_DATA 抠取

std::string ContentRepo::extractRouterJson(const std::string& html) {
  const size_t marker = html.find("_ROUTER_DATA");
  if (marker == std::string::npos) throw std::runtime_error("页面没有内容数据");
  const size_t first = html.find('{', marker);
  if (first == std::string::npos) throw std::runtime_error("页面数据格式错误");

  int depth = 0;
  bool quoted = false;
  bool escaped = false;
  for (size_t i = first; i < html.size(); ++i) {
    const char ch = html[i];
    if (quoted) {
      if (escaped) {
        escaped = false;
      } else if (ch == '\\') {
        escaped = true;
      } else if (ch == '"') {
        quoted = false;
      }
      continue;
    }
    if (ch == '"') {
      quoted = true;
    } else if (ch == '{' || ch == '[') {
      ++depth;
    } else if (ch == '}' || ch == ']') {
      --depth;
      if (depth == 0) return html.substr(first, i - first + 1);
    }
  }
  throw std::runtime_error("页面数据不完整");
}

// ---------------------------------------------------------------- 清晰度

int ContentRepo::qualityNumber(const std::string& value) {
  static const std::regex kLabel("2160|1440|1080|720|576|540|480|360");
  std::smatch match;
  if (std::regex_search(value, match, kLabel)) {
    return std::stoi(match.str());
  }
  static const std::map<std::string, int> kByWidth = {
      {"1920", 1080}, {"1280", 720}, {"1024", 576}, {"854", 480}, {"640", 360}};
  const auto it = kByWidth.find(value);
  if (it != kByWidth.end()) return it->second;
  if (value.size() >= 3 && value.size() <= 4 &&
      value.find_first_not_of("0123456789") == std::string::npos) {
    return std::stoi(value);
  }
  return 0;
}

// ------------------------------------------------------------------ 构造

ContentRepo::ContentRepo(Http& http, Signer signer)
    : http_(http), signer_(std::move(signer)) {}

// ------------------------------------------------------------------ 取文本

std::string ContentRepo::text(const std::string& url, const Signer::Request* signedRequest) {
  // 2026-11 起官网按 UA 区分可访问集数：App/移动 UA 只给 3 集，
  // 桌面浏览器 UA 给 5 集。页面请求一律用桌面 UA。
  const HeaderList base = {
      {"User-Agent", std::string(kWebUserAgent)},
      {"Accept-Language", "zh-CN,zh;q=0.9"}};

  HeaderList headers = base;
  std::optional<Bytes> body;
  if (signedRequest) {
    headers = mergeHeaders(base, signedRequest->headers);
    body = signedRequest->body;
  }

  const HttpResponse response = body ? http_.post(url, headers, *body) : http_.get(url, headers);
  if (std::getenv("HG_DEBUG")) {
    std::fprintf(stderr, "[HG_DEBUG] %s -> HTTP %d, %zu bytes\n", url.c_str(), response.status,
                 response.body.size());
    for (const auto& h : response.headers) {
      std::fprintf(stderr, "[HG_DEBUG] hdr: %s: %s\n", h.first.c_str(), h.second.c_str());
    }
    if (const char* dump = std::getenv("HG_DEBUG_DUMP")) {
      if (FILE* f = std::fopen(dump, "wb")) {
        std::fwrite(response.body.data(), 1, response.body.size(), f);
        std::fclose(f);
      }
    }
    std::fprintf(stderr, "[HG_DEBUG] body: %.600s\n",
                 std::string(response.body.begin(), response.body.end()).c_str());
  }
  if (response.status != 200) {
    throw std::runtime_error("内容请求失败（HTTP " + std::to_string(response.status) + "）");
  }
  if (response.body.size() > 16u * 1024u * 1024u) {
    throw std::runtime_error("内容响应过大");
  }
  return std::string(response.body.begin(), response.body.end());
}

// ---------------------------------------------------------------- 首页

// 分类页与首页用的是同一套数据结构，解析集中在这里。
CatalogPage ContentRepo::parseCategorySection(int page, const std::string& url) {
  const Json loader = Json::parse(extractRouterJson(text(url, nullptr)))["loaderData"];
  const Json* section = jobj(loader, "category_page");
  if (!section) section = jobj(loader, "category_$");
  if (!section) throw std::runtime_error("首页数据结构已变化");

  const Json* rows = jarr(*section, "recommendList");
  if (!rows) {
    const Json* categoryData = jobj(*section, "categoryData");
    if (categoryData) rows = jarr(*categoryData, "recommendList");
  }
  if (!rows) throw std::runtime_error("首页数据暂不可用");

  std::vector<Series> items;
  items.reserve(rows->size());
  for (const Json& row : *rows) items.push_back(card(row));
  items = valid(items);

  const Json* pagination = jobj(*section, "pagination");
  const int lastPage = pagination ? jint(*pagination, "totalPages", 100) : 100;

  CatalogPage out;
  out.items = std::move(items);
  out.hasMore = !out.items.empty() && page < std::min(lastPage, kMaxPage);
  return out;
}

CatalogPage ContentRepo::home(int page, ContentType type) {
  if (page < 1 || page > kMaxPage) throw std::runtime_error("页码超出范围");
  if (type == ContentType::Comic) return comicRanking(page);

  // 旧入口重定向到 /category/real-drama，这里直接用规范路径
  std::string url = std::string(vendor::kSiteBase) + "/category/real-drama";
  if (page > 1) url += "?page=" + std::to_string(page);
  return parseCategorySection(page, url);
}

CatalogPage ContentRepo::browse(int page, Category category) {
  if (page < 1 || page > kMaxPage) throw std::runtime_error("页码超出范围");
  std::string url = std::string(vendor::kSiteBase) + "/category/" + toSlug(category);
  if (page > 1) url += "?page=" + std::to_string(page);
  return parseCategorySection(page, url);
}

CatalogPage ContentRepo::ranking(int page, Category category) {
  if (page < 1 || page > kMaxPage) throw std::runtime_error("页码超出范围");
  if (!hasRanking(category)) throw std::runtime_error("该分类没有排行榜");
  const std::string slug = toSlug(category);
  const std::string base = std::string(vendor::kSiteBase) + "/rank/hot-" + slug;
  return parseRanking(page, base, "rank_hot-" + slug + "/page");
}

// ---------------------------------------------------------------- 搜索

CatalogPage ContentRepo::search(const std::string& keyword, int page, ContentType type) {
  if (keyword.empty() || keyword.size() > 80 || page < 1 || page > kMaxPage) {
    throw std::runtime_error("搜索参数不合法");
  }
  // 2026-11 之后：App 搜索接口（签名）对好/坏签名一律返回空 200（验签前短路），
  // 官网搜索页 SSR 里也不再输出 searchList。网站前端现在走免签名的
  // JSON 接口 /api/search/result，短剧与漫剧混排，翻页用 page 参数。
  (void)type;
  const std::string url = std::string(vendor::kSiteBase) + "/api/search/result?query=" +
                          encodeQueryValue(keyword) + "&page=" + std::to_string(page);
  const HeaderList headers = {
      {"Referer", std::string(vendor::kSiteBase) + "/search/" + encodeQueryValue(keyword)},
      {"User-Agent", kWebUserAgent},
      {"Accept-Language", "zh-CN,zh;q=0.9"},
  };
  const HttpResponse response = http_.get(url, headers);
  if (response.status != 200) {
    throw std::runtime_error("搜索请求失败（HTTP " + std::to_string(response.status) + "）");
  }
  const std::string body(response.body.begin(), response.body.end());
  const Json data = Json::parse(body);

  const Json* rows = jarr(data, "searchList");
  if (!rows) throw std::runtime_error("搜索数据结构已变化");

  std::vector<Series> items;
  items.reserve(rows->size());
  for (const Json& row : *rows) items.push_back(card(row));
  items = valid(items);

  CatalogPage out;
  out.items = std::move(items);
  out.hasMore = jbool(data, "hasMore", false) && page < kMaxPage;
  return out;
}

CatalogPage ContentRepo::appSearch(const std::string& keyword, int page, ContentType type) {
  OrderedValues values;
  for (const auto& item : deviceValues()) values.set(item.first, item.second);
  for (const char* key : {"version_code", "manifest_version_code",
                          "update_version_code", "pv_player"}) {
    values.set(key, "72232");
  }
  values.set("version_name", "7.2.2.32");
  values.set("query", keyword);
  values.set("count", "20");
  values.set("offset", std::to_string((page - 1) * 20));
  values.set("tab_type", std::to_string(type == ContentType::Comic ? 19 : 11));
  values.set("bookshelf_search_plan", "4");
  values.set("use_correct", "true");
  values.set("user_is_login", "0");

  // 游标键：类型 + 关键词 + 上一页。漫剧没有游标就无法翻页（上游语义如此）。
  const std::string cursorKey =
      toString(type) + "\x1f" + keyword + "\x1f" + std::to_string(page - 1);
  const auto found = searchCursors_.find(cursorKey);
  if (type == ContentType::Comic && page > 1 && found == searchCursors_.end()) {
    throw SearchSessionExpired();
  }
  if (found != searchCursors_.end()) {
    if (!found->second.searchId.empty()) values.set("search_id", found->second.searchId);
    if (!found->second.passback.empty()) values.set("passback", found->second.passback);
    if (found->second.hasOffset && found->second.offset >= 0) {
      values.set("offset", std::to_string(found->second.offset));
    }
  }

  const Signer::Request signedRequest =
      signer_.sign(std::string(vendor::kAppSearchApi), values.items());
  const Json data = Json::parse(text(signedRequest.url, &signedRequest));
  if (jint(data, "code", -1) != 0) throw std::runtime_error("搜索接口暂不可用");

  const Json* tabs = jarr(data, "search_tabs");
  if (!tabs) {
    const Json* inner = jobj(data, "data");
    if (inner) tabs = jarr(*inner, "search_tabs");
  }
  if (!tabs) throw std::runtime_error("搜索格式异常");

  const int wantTab = type == ContentType::Comic ? 19 : 11;
  const Json* tab = nullptr;
  for (const Json& candidate : *tabs) {
    if (jint(candidate, "tab_type", -1) == wantTab) {
      tab = &candidate;
      break;
    }
  }
  if (!tab) {
    throw std::runtime_error(toString(type) == "comic" ? "漫剧搜索暂不可用" : "短剧搜索暂不可用");
  }

  std::vector<Series> list;
  const Json* cells = jarr(*tab, "data");
  if (cells) {
    for (const Json& cell : *cells) {
      std::vector<const Json*> rows = {&cell};
      // lynx_data 里可能还嵌着一层 cell_data
      const std::string lynx = jstr(cell, "lynx_data");
      if (!lynx.empty()) {
        try {
          const Json nested = Json::parse(lynx);
          if (const Json* inner = jarr(nested, "cell_data")) {
            for (const Json& row : *inner) rows.push_back(&row);
          }
        } catch (...) {
          // lynx_data 不是合法 JSON 是常态，忽略即可
        }
      }
      for (const Json* row : rows) {
        const Json* videos = jarr(*row, "video_data");
        if (!videos || videos->empty()) continue;
        const Json& video = (*videos)[0];

        std::string id = jstr(video, "series_id");
        if (id.empty()) id = jstr(*row, "book_id");
        if (id.empty()) id = jstr(*row, "search_result_id");

        const Json* highlight = jobj(*row, "search_high_light");
        const Json* highlightTitle = highlight ? jobj(*highlight, "title") : nullptr;
        std::string title = highlightTitle ? jstr(*highlightTitle, "text") : "";
        if (title.empty()) title = jstr(video, "title");
        if (title.empty()) title = jstr(*row, "cell_name");

        const int count = jint(video, "episode_cnt", 0);
        std::string cover = jstr(video, "cover");
        if (cover.empty()) cover = jstr(video, "cover_url");

        Series series;
        series.id = id;
        series.title = title;
        series.cover = cleanUrl(cover);
        series.description = jstr(video, "video_desc");
        series.badge = count > 0 ? "全 " + std::to_string(count) + " 集"
                                 : jstr(video, "rec_text");
        series.tags = jstr(video, "sub_title");
        list.push_back(std::move(series));
      }
    }
  }

  SearchCursor next;
  next.searchId = jstr(*tab, "search_id");
  next.passback = jstr(*tab, "passback");
  const std::string nextOffset = jstr(*tab, "next_offset");
  if (!nextOffset.empty()) {
    try {
      next.offset = std::stoi(nextOffset);
      next.hasOffset = true;
    } catch (...) {
      next.hasOffset = false;
    }
  }
  searchCursors_[toString(type) + "\x1f" + keyword + "\x1f" + std::to_string(page)] = next;
  while (searchCursors_.size() > 100) searchCursors_.erase(searchCursors_.begin());

  CatalogPage out;
  out.items = valid(list);
  out.hasMore = jbool(*tab, "has_more", false) && page < kMaxPage;
  return out;
}

// ---------------------------------------------------------------- 详情

// 网页通道：卡片元数据齐全，但分集列表被服务端按 UA 锁死（3~5 集）。
Detail ContentRepo::webDetail(const std::string& seriesId) {
  const std::string url =
      std::string(vendor::kSiteBase) + "/detail?series_id=" + seriesId;
  const Json loader = Json::parse(extractRouterJson(text(url, nullptr)))["loaderData"];
  const Json* detailPage = jobj(loader, "detail_page");
  const Json* series = detailPage ? jobj(*detailPage, "seriesDetail") : nullptr;
  if (!series) throw std::runtime_error("剧集详情暂不可用");

  const Json* raw = jarr(*series, "vid_list");
  if (!raw) throw std::runtime_error("分集暂不可用");

  std::vector<std::string> episodes;
  episodes.reserve(raw->size());
  for (const Json& entry : *raw) {
    episodes.push_back(entry.is_string() ? entry.get<std::string>() : jstr(entry, "vid"));
  }
  if (episodes.empty()) throw std::runtime_error("分集数据异常");
  std::set<std::string> seen;
  for (const std::string& episode : episodes) {
    if (!isEpisodeId(episode) || !seen.insert(episode).second) {
      throw std::runtime_error("分集数据异常");
    }
  }

  Detail out;
  out.series = card(*series);
  out.series.id = seriesId;
  out.episodes = std::move(episodes);
  return out;
}

// video_detail/v1：全量分集。两条设备通道按优先级尝试：
//   A. 静态设备表原样（71332 原生版本，与搜索同款）—— 2026-12-04 PC 实测
//      返回 76 集全量，且不碰注册端点（该端点对匿名设备有间歇性频控）；
//   B. guest 注册设备 + 73932 —— 通道 A 被封时的备份。
// 两条通道的请求形态分别与 probe-detail2.mjs 的 static71332 / ohg 模式一致。
std::vector<std::string> ContentRepo::appEpisodeIds(const std::string& seriesId) {
  // 解析部分两通道共用：code 检查 + video_list 按 vid_index 排序去重。
  const auto parseEpisodes = [](const HttpResponse& response) {
    if (response.status != 200) {
      throw std::runtime_error("video_detail 不可用（HTTP " + std::to_string(response.status) + "）");
    }
    if (response.body.empty()) {
      throw std::runtime_error("video_detail 空响应（疑似设备频控）");
    }
    const Json root = Json::parse(std::string(response.body.begin(), response.body.end()));
    if (jint(root, "code", -1) != 0) {
      throw std::runtime_error("video_detail 返回错误 code=" + std::to_string(jint(root, "code", -1)));
    }
    const Json* data = jobj(root, "data");
    const Json* videoData = data ? jobj(*data, "video_data") : nullptr;
    const Json* videoList = videoData ? jarr(*videoData, "video_list") : nullptr;
    if (!videoList || videoList->empty()) throw std::runtime_error("video_detail 没有分集");

    std::vector<std::pair<int, std::string>> rows;
    for (const Json& entry : *videoList) {
      const std::string vid = jstr(entry, "vid");
      if (!isEpisodeId(vid)) continue;
      const int index = jint(entry, "vid_index", 0);
      rows.emplace_back(index, vid);
    }
    std::sort(rows.begin(), rows.end(),
              [](const auto& a, const auto& b) { return a.first < b.first; });

    std::vector<std::string> out;
    out.reserve(rows.size());
    std::set<std::string> seen;
    for (auto& row : rows) {
      if (seen.insert(row.second).second) out.push_back(std::move(row.second));
    }
    if (out.empty()) throw std::runtime_error("video_detail 分集数据异常");
    return out;
  };

  const std::string payload =
      "{\"series_id\":\"" + seriesId + "\",\"biz_param\":{"
      "\"caller_scene\":\"single_col\",\"detail_page_version\":0,"
      "\"from_video_id\":\"\",\"need_all_video_definition\":false,"
      "\"need_mp4_align\":false,\"source\":4,\"video_id_type\":1}}";
  const Bytes body(payload.begin(), payload.end());
  const std::string base =
      std::string(vendor_v5::kApiHost) + std::string(vendor_v5::kPathSeries);

  // 构造 73932 版本 + 指定设备的请求（通道 1 / 通道 3 共用）。
  const auto buildRequest = [&](const GuestProfile& profile) {
    OrderedValues values;
    for (const auto& item : deviceValues()) values.set(item.first, item.second);
    values.set("iid", profile.installId);
    values.set("device_id", profile.deviceId);
    values.set("cdid", profile.cdid);
    for (const char* key : {"version_code", "manifest_version_code",
                            "update_version_code", "pv_player"}) {
      values.set(key, std::string(vendor_v5::kVersionCode));
    }
    values.set("version_name", std::string(vendor_v5::kVersionName));
    Signer::Request request = signer_.sign(base, values.items(), body);
    for (auto& head : request.headers) {
      if (head.first == "User-Agent") head.second = std::string(vendor_v5::kAppUserAgent);
    }
    return request;
  };

  // 通道 1：内置默认设备 + 73932（与 probe-detail2 ohg 模式一致，2026-12-04
  // 实测全量）。静态设备表当天被封，这条是唯一实测可用的凭证。
  try {
    const Signer::Request request = buildRequest(guest());
    const HttpResponse response = http_.post(request.url, request.headers, *request.body);
    std::vector<std::string> episodes = parseEpisodes(response);
    debugLog("detail: 内置设备通道成功，" + std::to_string(episodes.size()) + " 集");
    return episodes;
  } catch (const std::exception& ex) {
    debugLog(std::string("detail: 内置设备通道失败：") + ex.what());
  }

  // 通道 2：静态设备表原样（71332）。曾经全量，2026-12-04 起被服务端封禁
  // （110001），留作冗余 —— 服务端策略随时会轮换。
  try {
    OrderedValues values;
    for (const auto& item : deviceValues()) values.set(item.first, item.second);
    // signer 对带 body 的请求自动用 71332 的 kVideoUserAgent，与设备表版本一致。
    const Signer::Request request = signer_.sign(base, values.items(), body);
    const HttpResponse response = http_.post(request.url, request.headers, *request.body);
    std::vector<std::string> episodes = parseEpisodes(response);
    debugLog("detail: 静态设备通道成功，" + std::to_string(episodes.size()) + " 集");
    return episodes;
  } catch (const std::exception& ex) {
    debugLog(std::string("detail: 静态设备通道失败：") + ex.what());
  }

  // 通道 3：现场注册一台新设备再试。服务端当前对新注册设备一律 110001，
  // 但策略随时会放松 —— 留作兜底，失败也不阻塞前两条通道的结论。
  try {
    const Signer::Request request = buildRequest(guest(true));
    const HttpResponse response = http_.post(request.url, request.headers, *request.body);
    std::vector<std::string> episodes = parseEpisodes(response);
    debugLog("detail: 现场注册通道成功，" + std::to_string(episodes.size()) + " 集");
    return episodes;
  } catch (const std::exception& ex) {
    debugLog(std::string("detail: 现场注册通道失败：") + ex.what());
  }

  throw std::runtime_error("全部分集通道不可用（内置/静态/现场注册均失败）");
}

Detail ContentRepo::detail(const std::string& seriesId) {
  if (!isSeriesId(seriesId)) throw std::runtime_error("剧集 ID 不合法");

  // 网页通道给元数据（标题/封面/简介），App 通道给全量分集。
  // 两条通道独立失败互不拖累：
  //   * 网页失败 → 卡片信息空着，分集仍可全量；
  //   * App 失败 → 回到网页分集（3~5 集，总比打不开强）。
  Detail out;
  out.series.id = seriesId;
  std::vector<std::string> webEpisodes;
  try {
    out = webDetail(seriesId);
    webEpisodes = out.episodes;
  } catch (...) {
  }
  try {
    std::vector<std::string> episodes = appEpisodeIds(seriesId);
    if (episodes.size() >= webEpisodes.size()) out.episodes = std::move(episodes);
  } catch (...) {
  }
  if (out.episodes.empty()) throw std::runtime_error("分集暂不可用");

  // 缓存两份列表给 stream() 的播放回退映射（App 分集 ID 与网页 vid 不同空间）。
  if (episodeMaps_.size() > 16) episodeMaps_.clear();
  EpisodeMap& map = episodeMaps_[seriesId];
  map.webIds = std::move(webEpisodes);
  map.appIds = out.episodes;
  return out;
}

// ---------------------------------------------------------------- 播放解析

// 网页通道：play-info。集数被封（且只有 480p/720p），仅作 V5 失败时的回退。
StreamInfo ContentRepo::webStream(const std::string& seriesId, const std::string& episodeId,
                                  int maxQuality) {
  // ⚠ 2026-10-15 起上游把第三方客户端的播放接口整体封死了。
  //   fqnovel 域名下的 video_model / multi_video_model 对所有请求（含合法签名）
  //   一律返回空 200 或 110001 —— **坏签名与好签名返回完全一致**，
  //   说明服务端在验签之前就短路了。这不是我们的移植问题，换签名/换设备指纹都没用。
  //
  //   现行可用的通道是网页版自己走的那条：网站域名下的 play-info。
  //   它不需要 App 签名，但防盗链要求带上站点来源，且**同时校验剧集 ID 与分集 ID**
  //   —— 两者不配套直接 403，所以 stream() 的签名从"只给分集"改成了"剧集 + 分集"。
  //
  // ⚠ 档位只认 480p / 720p，其余值（含 1080p）返回 400。
  std::string definition = "720p";
  if (maxQuality > 0 && maxQuality <= 480) definition = "480p";

  const std::string endpoint = std::string(vendor::kSiteBase) + "/api/video/protected/play-info";
  const std::string payload = "{\"series_id\":\"" + seriesId + "\",\"item_id\":\"" + episodeId +
                              "\",\"definition\":\"" + definition + "\"}";
  const Bytes body(payload.begin(), payload.end());

  const HeaderList headers = {
      {"Origin", std::string(vendor::kSiteBase)},
      {"Referer", std::string(vendor::kSiteBase) + "/player/" + seriesId + "/" + episodeId},
      {"User-Agent", kWebUserAgent},
      {"Content-Type", "application/json"},
  };
  HttpResponse response;
  // 调试钩子：把一份保存好的 play-info 响应喂进来，避免反复打上游 ——
  // 这个接口按 IP 限流，密集调试时会被 403，根本走不到解析这一步。
  // 正式路径下这个变量不设，一行都不影响。
  if (const char* replay = std::getenv("HG_PLAY_INFO_FILE")) {
    std::FILE* file = std::fopen(replay, "rb");
    if (!file) throw std::runtime_error("无法打开 HG_PLAY_INFO_FILE");
    Bytes blob;
    char buffer[8192];
    size_t got = 0;
    while ((got = std::fread(buffer, 1, sizeof(buffer), file)) > 0) {
      blob.insert(blob.end(), buffer, buffer + got);
    }
    std::fclose(file);
    response.status = 200;
    response.body = std::move(blob);
  } else {
    response = http_.post(endpoint, headers, body);
    // 同理：把成功的响应落盘，供后续离线调试与回归使用。
    if (response.status == 200) {
      if (const char* save = std::getenv("HG_PLAY_INFO_SAVE")) {
        if (std::FILE* out = std::fopen(save, "wb")) {
          std::fwrite(response.body.data(), 1, response.body.size(), out);
          std::fclose(out);
        }
      }
    }
  }

  // 403 / 400 的响应体是 {"error":"..."}，原样带出来 —— "播放接口暂不可用"
  // 这种笼统说法在排查时毫无用处，加密资源不可用与参数错误处理方式完全不同。
  if (response.status != 200) {
    std::string reason;
    try {
      const Json err = Json::parse(std::string(response.body.begin(), response.body.end()));
      reason = jstr(err, "error");
    } catch (...) {
    }
    throw std::runtime_error("播放接口不可用（HTTP " + std::to_string(response.status) +
                             (reason.empty() ? "" : "：" + reason) + "）");
  }

  const Json root = Json::parse(std::string(response.body.begin(), response.body.end()));
  const Json* resp = jobj(root, "base_resp");
  const int code = resp ? jint(*resp, "StatusCode") : 0;
  if (code != 0) {
    throw std::runtime_error("播放接口返回错误 code=" + std::to_string(code) +
                             (resp ? "（" + jstr(*resp, "StatusMessage") + "）" : ""));
  }

  const Json* info = jobj(root, "play_info");
  if (!info) throw std::runtime_error("播放信息为空");

  // 视频在外层，音频嵌在 audio 里，两者结构相同。
  const auto parseTrack = [](const Json& source) {
    DashTrack track;
    track.url = jstr(source, "main_url");
    track.backupUrl = jstr(source, "backup_url");
    track.codecType = jstr(source, "codec_type");
    const std::string total = jstr(source, "size");
    if (!total.empty()) {
      try {
        track.total = std::stoll(total);
      } catch (...) {
        track.total = 0;
      }
    }
    const std::string duration = jstr(source, "duration");
    if (!duration.empty()) {
      try {
        track.duration = std::stod(duration);
      } catch (...) {
        track.duration = 0;
      }
    }
    const std::string bandwidth = jstr(source, "bandwidth");
    if (!bandwidth.empty()) {
      try {
        track.bandwidth = std::stoll(bandwidth);
      } catch (...) {
        track.bandwidth = 0;
      }
    }
    track.width = jint(source, "width");
    track.height = jint(source, "height");
    parseRange(jstr(source, "init_range"), track.initEnd);
    parseRange(jstr(source, "index_range"), track.indexStart, track.indexEnd);
    int64_t firstMoofEnd = 0;
    parseRange(jstr(source, "first_moof_range"), track.firstMoof, firstMoofEnd);
    return track;
  };

  StreamInfo out;
  out.episodeId = episodeId;
  out.dash = true;
  out.video = parseTrack(*info);
  if (const Json* audio = jobj(*info, "audio")) out.audio = parseTrack(*audio);
  if (out.video.url.empty()) throw std::runtime_error("播放地址为空");

  const std::string definitionText = jstr(*info, "definition");
  out.quality = definitionText.empty() ? "自动" : definitionText;

  const std::string accessKey = jstr(*info, "player_access_key");
  out.rawKey = accessKey;
  if (!accessKey.empty()) out.key = media_crypto::deriveAccessKey(accessKey);
  return out;
}

// V5 播放通道（2026-11 起 App 实际走的协议）：
//   POST multi_video_model/player/v1，V5 签名（x-helios/x-medusa）+ gzip body。
// 请求形态与 ohgplay（Go harness，live 6/6 成功）逐字段一致。
StreamInfo ContentRepo::appStream(const std::string& seriesId, const std::string& episodeId,
                                  int maxQuality) {
  (void)seriesId;  // V5 接口只认分集 ID
  const GuestProfile& profile = guest();

  // 与 Go PlaybackV5Pairs 相同的键序（顺序进签名）。设备档与注册机型一致
  // （Xiaomi 23127PN0CC）—— medusa 的设备环境就是从这些值算出来的。
  QueryValues pairs;
  const auto put = [&pairs](std::string key, std::string value) {
    pairs.emplace_back(std::move(key), std::move(value));
  };
  put("device_platform", "android");
  put("os", "android");
  put("ssmix", "a");
  put("_rticket", "");  // 空槽位：签名器把毫秒票据填进来
  put("cdid", profile.cdid);
  put("channel", std::string(vendor_v5::kDeviceChannel));
  put("aid", std::string(vendor_v5::kAppId));
  put("app_name", "novelread");
  put("version_code", std::string(vendor_v5::kPlaybackVersionCode));
  put("version_name", std::string(vendor_v5::kPlaybackVersionName));
  put("manifest_version_code", std::string(vendor_v5::kPlaybackVersionCode));
  put("update_version_code", std::string(vendor_v5::kPlaybackVersionCode));
  put("resolution", std::string(vendor_v5::kResolution));
  put("dpi", std::string(vendor_v5::kDpi));
  put("device_type", std::string(vendor_v5::kDeviceModel));
  put("device_brand", std::string(vendor_v5::kDeviceBrand));
  put("language", "zh");
  put("os_api", std::string(vendor_v5::kOsApi));
  put("os_version", std::string(vendor_v5::kOsVersion));
  put("ac", "wifi");
  put("host_abi", "arm64-v8a");
  put("dragon_device_type", "phone");
  put("pv_player", std::string(vendor_v5::kPlaybackVersionCode));
  put("compliance_status", "0");
  put("need_personal_recommend", "1");
  put("player_so_load", "1");
  put("is_android_pad_screen", "0");
  put("iid", profile.installId);
  put("device_id", profile.deviceId);

  // 请求体：键按字母序（Go json.Marshal(map) 的输出形态），gzip 一次。
  // device_level 必须是 1：3 会让服务端下发 bytevc2（ffmpeg/mpv 解不了）。
  const std::string payload =
      "{\"biz_param\":{"
      "\"detail_page_version\":0,\"device_level\":1,"
      "\"disable_digg_stat\":false,\"disable_video_relate_book\":false,"
      "\"need_all_video_definition\":true,\"need_mp4_align\":false,"
      "\"use_os_player\":false,\"use_server_dns\":false,\"video_platform\":1024},"
      "\"mixed_video_id_map\":{\"1004\":[\"" + episodeId + "\"]},"
      "\"dr_scene\":\"player\"}";
  const Bytes plain(payload.begin(), payload.end());
  const Bytes body = gzipStored(plain);

  const int64_t nowMillis = signerClockMillis();
  // ⚠ 不能叫 signed —— 那是 C++ 关键字
  const std::optional<PlaybackV5Request> signedReq =
      playbackV5Sign(pairs, nowMillis, body);
  if (!signedReq) throw std::runtime_error("V5 签名生成失败");

  HeaderList headers = signedReq->headers;
  const auto add = [&headers](std::string key, std::string value) {
    headers.emplace_back(std::move(key), std::move(value));
  };
  add("User-Agent", std::string(vendor_v5::kPlaybackUserAgent));
  add("Accept", "application/json; charset=utf-8,application/x-protobuf");
  add("x-xs-from-web", "0");
  add("Content-Encoding", "gzip");
  add("x-ss-dp", std::string(vendor_v5::kAppId));
  add("lc", "101");
  add("x-reading-request",
      std::to_string(nowMillis) + "-" + std::to_string(readingRandom()));
  add("Cookie", profile.cookie());

  const std::string url = std::string(vendor_v5::kApiHost) +
                          std::string(vendor_v5::kPathPlaybackV5) + "?" + signedReq->query;
  const HttpResponse response = http_.post(url, headers, body);
  if (response.status != 200) {
    throw std::runtime_error("V5 播放接口不可用（HTTP " + std::to_string(response.status) + "）");
  }
  if (response.body.empty()) {
    // 匿名设备频控的特征：好签名也回 0 字节。上层可回退网页通道。
    throw std::runtime_error("V5 播放接口返回空响应（疑似设备频控）");
  }

  const Json root = Json::parse(std::string(response.body.begin(), response.body.end()));
  if (jint(root, "code", -1) != 0) {
    throw std::runtime_error("V5 播放接口返回错误 code=" +
                             std::to_string(jint(root, "code", -1)) + " " +
                             jstr(root, "message"));
  }
  const Json* data = jobj(root, "data");
  if (!data) throw std::runtime_error("V5 响应缺 data");
  // 模型在 data["1004"][episodeID].video_model（字符串内嵌 JSON）或
  // data[episodeID].video_model，两种布局都收。
  const Json* group = jobj(*data, "1004");
  const Json* entry = group ? jobj(*group, episodeId) : nullptr;
  if (!entry) entry = jobj(*data, episodeId);
  if (!entry) throw std::runtime_error("V5 响应没有该分集的模型");

  // video_model 可能是字符串（内嵌 JSON）也可能是对象
  Json model;
  if (entry->contains("video_model")) {
    const Json& raw = (*entry)["video_model"];
    if (raw.is_string()) {
      model = Json::parse(raw.get<std::string>());
    } else if (raw.is_object()) {
      model = raw;
    } else {
      throw std::runtime_error("video_model 形态异常");
    }
  } else {
    throw std::runtime_error("video_model 缺失");
  }

  const std::string seedText = jstr(model, "key_seed");
  const Json* videoList = jobj(model, "video_list");
  if (!videoList || videoList->empty()) throw std::runtime_error("video_list 为空");

  struct Candidate {
    int quality = 0;
    std::string key;
    const Json* item = nullptr;
  };
  // 与 webStream 的旧实现同一套选择策略：排除 bytevc2（ffmpeg/mpv 解不了），
  // 清晰度降序、同档按键名升序，选不超过 maxQuality 的最高档。
  std::vector<Candidate> rows;
  for (auto it = videoList->begin(); it != videoList->end(); ++it) {
    if (!it->is_object()) continue;
    const std::string mainUrl = jstr(*it, "main_url");
    if (mainUrl.empty()) continue;
    std::string codec = jstr(*it, "codec_type");
    for (char& ch : codec) ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
    if (codec == "bytevc2" || codec == "bvc2") continue;

    std::string label = jstr(*it, "quality_desc");
    if (label.empty()) label = jstr(*it, "height");
    if (label.empty()) label = jstr(*it, "vheight");
    if (label.empty()) label = jstr(*it, "quality");
    if (label.empty()) label = it.key();
    rows.push_back(Candidate{qualityNumber(label), it.key(), &(*it)});
  }
  std::sort(rows.begin(), rows.end(), [](const Candidate& a, const Candidate& b) {
    if (a.quality != b.quality) return a.quality > b.quality;
    return a.key < b.key;
  });
  const Candidate* selected = nullptr;
  for (const Candidate& candidate : rows) {
    if (candidate.quality > 0 && candidate.quality <= maxQuality) {
      selected = &candidate;
      break;
    }
  }
  if (!selected && !rows.empty()) selected = &rows.back();
  if (!selected) throw std::runtime_error("V5 没有可播放的清晰度（资源缺失或全为 bytevc2）");

  std::string url2 = cleanUrl(jstr(*selected->item, "main_url"));
  if (!seedText.empty()) url2 = media_crypto::decryptUrl(url2, fromBase64(seedText));
  if (url2.rfind("https://", 0) != 0 && url2.rfind("http://", 0) != 0) {
    throw std::runtime_error("播放地址无效");
  }

  StreamInfo out;
  out.url = std::move(url2);
  out.episodeId = episodeId;
  const std::string spade = jstr(*selected->item, "spade_a");
  out.rawKey = spade;
  if (!spade.empty()) out.key = media_crypto::deriveKey(spade);
  if (selected->quality > 0) {
    out.quality = std::to_string(selected->quality) + "P";
    if (selected->quality > maxQuality) out.quality += "（兼容资源）";
  } else {
    out.quality = "自动";
  }
  return out;
}

StreamInfo ContentRepo::stream(const std::string& seriesId, const std::string& episodeId,
                               int maxQuality) {
  if (!isSeriesId(seriesId)) throw std::runtime_error("剧集 ID 不合法");
  if (!isEpisodeId(episodeId)) throw std::runtime_error("分集 ID 不合法");

  // 网页 vid（v1_ 前缀）只能走 play-info：两套 ID 空间不通用。
  const bool isWebId = episodeId.compare(0, 3, "v1_") == 0;
  if (isWebId) return webStream(seriesId, episodeId, maxQuality);

  // App 数字分集 ID → V5 通道。
  std::string v5Error;
  try {
    return appStream(seriesId, episodeId, maxQuality);
  } catch (const std::exception& ex) {
    v5Error = ex.what();
    debugLog(std::string("stream: V5 通道失败：") + v5Error);
    // 空响应 = 设备被频控。强制注册一台新设备再试一次
    // （openhongguo 的 ErrAnonymousLimited 模式）。其余错误不值得烧注册额度。
    if (std::strstr(v5Error.c_str(), "空响应") != nullptr) {
      try {
        guest(true);  // 丢掉旧档案，下次 guest() 重新注册
        StreamInfo retry = appStream(seriesId, episodeId, maxQuality);
        debugLog("stream: 换新设备后 V5 重试成功");
        return retry;
      } catch (const std::exception& ex2) {
        v5Error = ex2.what();
        debugLog(std::string("stream: 换新设备重试仍失败：") + v5Error);
      }
    }
  }

  // V5 不可用：按 detail() 时缓存的位置映射回网页 vid。
  // play-info 校验 vid 必须属于该剧，App 数字 ID 直接给会 400，所以只能对位换。
  const auto it = episodeMaps_.find(seriesId);
  if (it != episodeMaps_.end()) {
    const EpisodeMap& map = it->second;
    for (size_t index = 0; index < map.appIds.size(); ++index) {
      if (map.appIds[index] != episodeId) continue;
      if (index < map.webIds.size() && map.webIds[index] != episodeId) {
        debugLog("stream: 位置映射回退网页通道（第 " + std::to_string(index + 1) + " 集）");
        return webStream(seriesId, map.webIds[index], maxQuality);
      }
      break;
    }
    // 映射表里没有这一集：多半是 detail() 之后服务端更新了分集。
    debugLog("stream: 映射表中找不到该分集，无法回退");
  } else {
    debugLog("stream: 无缓存映射（详情页未走过 detail），无法回退");
  }
  // 真机没有日志可看，把 V5 的真实失败原因带进弹窗，用户截图就能定位。
  throw std::runtime_error("播放失败（V5 通道：" + v5Error +
                           "）；该集超出了网页回退通道的范围");
}

// ---------------------------------------------------------------- 匿名设备

const GuestProfile& ContentRepo::guest(bool forceNew) {
  std::lock_guard<std::mutex> guard(guestMutex_);
  const char* overridePath = std::getenv("HG_GUEST_FILE");
  const std::string path =
      overridePath ? overridePath : std::string(storageDir()) + "hongguo_guest.json";
  const GuestProfile bundled = defaultGuestProfile();

  if (!forceNew) {
    if (guest_) return *guest_;
    // 内置档案优先：这是打包时实测可用的凭证。落盘档案不作为冷启动首选 ——
    // 2026-12-04 起服务端对**新注册**的匿名设备一律 110001，早前注册留下
    // 的档案可能是已封设备。
    guest_ = bundled;
    return *guest_;
  }

  // forceNew：换一台设备再试。轮换顺序：其他候选 → 内置 → 现场注册。
  if (!guest_) guest_ = bundled;
  if (guest_->deviceId != bundled.deviceId) {
    // 当前用的是落盘档案或注册所得 → 先换回内置
    debugLog("guest: 轮换到内置设备");
    guest_ = bundled;
    return *guest_;
  }
  if (auto existing = loadGuestProfile(path)) {
    if (existing->valid() && existing->deviceId != bundled.deviceId) {
      debugLog("guest: 轮换到落盘档案设备 " + existing->deviceId);
      guest_ = std::move(*existing);
      return *guest_;
    }
  }
  // 都不可用 → 现场注册（重试 3 次，间隔抖动）
  std::string lastError;
  std::mt19937_64 jitter(static_cast<uint64_t>(std::time(nullptr)) *
                         0x9e3779b97f4a7c15ULL);
  for (int attempt = 1; attempt <= 3; ++attempt) {
    try {
      guest_ = registerGuestDevice(http_);
      saveGuestProfile(path, *guest_);
      debugLog("guest: 注册成功（第 " + std::to_string(attempt) + " 次尝试），device_id=" +
               guest_->deviceId);
      return *guest_;
    } catch (const std::exception& ex) {
      lastError = ex.what();
      debugLog("guest: 注册失败（第 " + std::to_string(attempt) + " 次）：" + lastError);
      if (attempt < 3) {
        std::this_thread::sleep_for(
            std::chrono::milliseconds(800 + static_cast<int>(jitter() % 1200)));
      }
    }
  }
  throw std::runtime_error("匿名设备注册失败（已重试 3 次）：" + lastError);
}

// ---------------------------------------------------------------- 漫剧榜单

CatalogPage ContentRepo::comicRanking(int page) {
  return parseRanking(page, std::string(vendor::kSiteBase) + "/rank/hot-comic-drama",
                      "rank_hot-comic-drama/page");
}

CatalogPage ContentRepo::parseRanking(int page, const std::string& baseUrl,
                                      const std::string& rankKey) {
  (void)rankKey;  // 解析走渲染版 HTML，不再依赖脚本标签里的 key
  const std::string url = baseUrl + "?page=" + std::to_string(page);
  const std::string html = text(url, nullptr);

  std::vector<Series> items;
  std::map<std::string, RankPosition> positions;

  // 按 <article 切段，逐段解析
  static const std::string kOpen = "<article";
  static const std::string kClose = "</article>";
  size_t cursor = 0;
  while (true) {
    const size_t begin = html.find(kOpen, cursor);
    if (begin == std::string::npos) break;
    const size_t finish = html.find(kClose, begin);
    if (finish == std::string::npos) break;
    cursor = finish + kClose.size();

    Series series;
    RankPosition position;
    if (!parseRankArticle(html.substr(begin, cursor - begin), series, position)) continue;
    if (!positions.count(series.id)) positions[series.id] = position;
    items.push_back(std::move(series));
  }

  items = valid(items);
  if (items.empty()) {
    throw std::runtime_error("榜单页没有解析出任何条目（页面结构可能已变化）");
  }

  // 只保留仍然存在的剧目的名次
  std::map<std::string, RankPosition> kept;
  for (const auto& entry : positions) {
    for (const Series& series : items) {
      if (series.id == entry.first) {
        kept.insert(entry);
        break;
      }
    }
  }

  // 榜单页固定一屏，没有翻页
  CatalogPage out;
  out.items = std::move(items);
  out.hasMore = false;
  out.ranking = ComicRanking{std::move(kept), 1, ""};
  return out;
}

}  // namespace hongguo
