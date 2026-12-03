// SPDX-License-Identifier: GPL-3.0-only
//
// 播放协议 v04.10.03（V5）签名链。逐函数对照 openhongguo Go 实现：
//   f13_v5.go / medusa_v5.go / medusa_device.go / helios.go /
//   playback_v5_aes.go / aes.go / sign/request.go
#include "hongguo/signer_v5.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <stdexcept>

#include "hongguo/digest.hpp"
#include "hongguo/protobuf.hpp"
#include "hongguo/vendor.hpp"
#include "hongguo/vendor_v5.hpp"

namespace hongguo {
namespace {

namespace pb = protobuf;  // 命名空间别名（protobuf 是 namespace，不是类型）

// ---- 位运算补充 ----

uint8_t ror8(uint8_t value, uint32_t count) {
  count &= 7;
  if (count == 0) return value;
  return static_cast<uint8_t>((value >> count) | (value << (8 - count)));
}

uint64_t readLE64(const uint8_t* data) {
  uint64_t out = 0;
  std::memcpy(&out, data, 8);
  return out;
}

void putLE64(uint8_t* out, uint64_t value) { std::memcpy(out, &value, 8); }

// ---- SHA-256（medusa_device 派生用；digest.hpp 未提供）----

class Sha256 {
 public:
  Sha256() { reset(); }

  void update(const uint8_t* data, size_t len) {
    total_ += len;
    while (len > 0) {
      const size_t take = std::min(len, static_cast<size_t>(64) - bufLen_);
      std::memcpy(buf_ + bufLen_, data, take);
      bufLen_ += take;
      data += take;
      len -= take;
      if (bufLen_ == 64) {
        compress(buf_);
        bufLen_ = 0;
      }
    }
  }

  std::array<uint8_t, 32> finish() {
    const uint64_t bitLen = total_ * 8;
    const uint8_t pad = 0x80;
    update(&pad, 1);
    const uint8_t zero = 0;
    while (bufLen_ != 56) update(&zero, 1);
    uint8_t lenBytes[8];
    for (int i = 0; i < 8; ++i) lenBytes[i] = static_cast<uint8_t>(bitLen >> (56 - i * 8));
    update(lenBytes, 8);
    std::array<uint8_t, 32> out{};
    for (int i = 0; i < 8; ++i) {
      out[i * 4 + 0] = static_cast<uint8_t>(h_[i] >> 24);
      out[i * 4 + 1] = static_cast<uint8_t>(h_[i] >> 16);
      out[i * 4 + 2] = static_cast<uint8_t>(h_[i] >> 8);
      out[i * 4 + 3] = static_cast<uint8_t>(h_[i]);
    }
    return out;
  }

 private:
  static uint32_t rotr(uint32_t v, int n) { return (v >> n) | (v << (32 - n)); }

  void compress(const uint8_t* block) {
    static const uint32_t kK[64] = {
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};
    uint32_t w[64];
    for (int i = 0; i < 16; ++i) {
      w[i] = (static_cast<uint32_t>(block[i * 4]) << 24) |
             (static_cast<uint32_t>(block[i * 4 + 1]) << 16) |
             (static_cast<uint32_t>(block[i * 4 + 2]) << 8) |
             static_cast<uint32_t>(block[i * 4 + 3]);
    }
    for (int i = 16; i < 64; ++i) {
      const uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
      const uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
      w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = h_[0], b = h_[1], c = h_[2], d = h_[3];
    uint32_t e = h_[4], f = h_[5], g = h_[6], h = h_[7];
    for (int i = 0; i < 64; ++i) {
      const uint32_t s1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const uint32_t ch = (e & f) ^ (~e & g);
      const uint32_t t1 = h + s1 + ch + kK[i] + w[i];
      const uint32_t s0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
      const uint32_t t2 = s0 + maj;
      h = g;
      g = f;
      f = e;
      e = d + t1;
      d = c;
      c = b;
      b = a;
      a = t1 + t2;
    }
    h_[0] += a;
    h_[1] += b;
    h_[2] += c;
    h_[3] += d;
    h_[4] += e;
    h_[5] += f;
    h_[6] += g;
    h_[7] += h;
  }

  void reset() {
    h_[0] = 0x6a09e667u;
    h_[1] = 0xbb67ae85u;
    h_[2] = 0x3c6ef372u;
    h_[3] = 0xa54ff53au;
    h_[4] = 0x510e527fu;
    h_[5] = 0x9b05688cu;
    h_[6] = 0x1f83d9abu;
    h_[7] = 0x5be0cd19u;
    total_ = 0;
    bufLen_ = 0;
  }

  uint8_t buf_[64];
  size_t bufLen_ = 0;
  uint64_t total_ = 0;
  uint32_t h_[8];
};

std::array<uint8_t, 32> sha256Local(const Bytes& data) {
  Sha256 sha;
  sha.update(data.data(), data.size());
  return sha.finish();
}

// ---- getIV（f13V5Variant 用）----

uint32_t getIvLocal(uint32_t iv, const Bytes& data) {
  for (size_t i = 0; i < data.size(); ++i) {
    const uint32_t b = data[i];
    if (i % 2 == 0) {
      iv = (iv >> 4) ^ iv ^ (iv << 6) ^ b;
    } else {
      const uint32_t inner = (iv >> 7) ^ iv ^ (b | (iv << 12));
      iv = ~inner;
    }
  }
  return iv;
}

// ---- f13 V5 ----

uint32_t f13V5Variant(const Bytes& querySm3, const Bytes& bodyMd5, uint32_t ts) {
  uint32_t iv = getIvLocal(0x20230928u, querySm3);
  iv = getIvLocal(iv, bodyMd5);
  iv = getIvLocal(iv, le32(ts));
  return iv & 15;
}

Bytes f13V5Tail(const std::array<uint8_t, 16>& head) {
  uint32_t h = 0x20220420u;
  for (int i = 0; i < 8; ++i) {
    const uint32_t cb = head[i];
    if ((i & 1) == 0) {
      h = (h << 7) ^ cb ^ (h >> 3) ^ h;
    } else {
      h = ~(((h << 11) | cb) ^ (h >> 5) ^ h);
    }
  }
  Bytes out = le32(h);
  out[0] &= 0xdb;
  out[3] ^= 1;
  return out;
}

std::array<uint8_t, 16> f13V5HeadMD5(const Bytes& querySm3, const Bytes& bodyMd5, uint32_t ts) {
  uint8_t in[52] = {0};
  std::memcpy(in, querySm3.data(), 32);
  std::memcpy(in + 32, bodyMd5.data(), 16);
  const uint32_t tsLE = ts;
  std::memcpy(in + 48, &tsLE, 4);

  uint8_t pad[8];
  for (int i = 0; i < 8; ++i) pad[i] = ror8(vendor_v5::kF13V5Pad[i], (ts - 1) & 7);
  const uint32_t pad0 = readU32LE(Bytes(pad, pad + 8), 0);
  const uint32_t pad4 = readU32LE(Bytes(pad, pad + 8), 4);
  auto w = [&](int at) { return readU32LE(Bytes(in, in + 52), at); };

  const uint32_t m[16] = {
      w(36), w(32), pad0, w(24),
      w(40), w(28), pad4, w(44),
      w(0),  w(4),  w(8), 0x1a0u,
      w(48), w(16), w(20), w(12),
  };

  uint32_t iv[4];
  for (int i = 0; i < 4; ++i) iv[i] = ror32(vendor_v5::kF13V5IV[i], static_cast<int>((ts + 2) & 31));
  uint32_t a = iv[0], b = iv[1], c = iv[2], d = iv[3];
  for (int i = 0; i < 64; ++i) {
    uint32_t f;
    switch (i / 16) {
      case 0: f = d ^ (b & (c ^ d)); break;
      case 1: f = c ^ (d & (b ^ c)); break;
      case 2: f = b ^ c ^ d; break;
      default: f = c ^ (b | ~d); break;
    }
    const uint32_t k =
        ror32(vendor_v5::kF13V5K[i], static_cast<int>((ts + 3 + static_cast<uint32_t>(i / 16)) & 31));
    const uint32_t x = a + f + m[vendor_v5::kF13V5Order[i]] + k;
    // Go 元组赋值：a, b, c, d = d, b+rol(x), b, c（全部使用旧值）
    const uint32_t oldB = b, oldC = c, oldD = d;
    a = oldD;
    b = oldB + rol32(x, static_cast<int>(vendor_v5::kF13V5Shift[i]));
    c = oldB;
    d = oldC;
  }
  std::array<uint8_t, 16> out{};
  const uint32_t state[4] = {a, b, c, d};
  for (int i = 0; i < 4; ++i) {
    const uint32_t value =
        (iv[i] + state[i]) ^ ror32(vendor_v5::kF13V5Final[i], static_cast<int>((ts + 8) & 31));
    std::memcpy(out.data() + i * 4, &value, 4);
  }
  return out;
}

std::array<uint8_t, 16> f13V5HeadSHA(const Bytes& querySm3, const Bytes& bodyMd5, uint32_t ts) {
  constexpr uint32_t kSeed = 0x9d4a97c2u;
  const uint32_t count = kSeed + ts;

  uint32_t table[64];
  for (int i = 0; i < 64; ++i) table[i] = ror32(vendor::kHashTable[i], static_cast<int>(count + 1));

  uint8_t pad[4] = {0xfa, 0x45, 0x61, 0xd7};
  for (int i = 0; i < 4; ++i) {
    pad[i] = static_cast<uint8_t>((static_cast<uint16_t>(pad[i]) | (static_cast<uint16_t>(pad[i]) << 8)) >>
                                  ((count + 2) & 7));
  }

  Bytes block;
  block.reserve(64);
  block.insert(block.end(), querySm3.begin(), querySm3.end());
  block.insert(block.end(), bodyMd5.begin(), bodyMd5.end());
  const Bytes tsBytes = le32(ts);
  block.insert(block.end(), tsBytes.begin(), tsBytes.end());
  block.insert(block.end(), pad, pad + 4);
  const uint8_t tail[8] = {0, 0, 0, 0, 0, 0, 1, 0xa0};
  block.insert(block.end(), tail, tail + 8);

  std::vector<uint32_t> di;
  di.reserve(128);
  for (size_t off = 0; off + 4 <= block.size(); off += 4) di.push_back(readU32BE(block, off));
  uint32_t di0 = di[0];
  for (int i = 0; i < 112; ++i) {
    const uint32_t di1 = di[i + 1];
    const uint32_t di14 = di[i + 14];
    const uint32_t r1 = rol32(di1, 14) ^ rol32(di1, 25) ^ (di1 >> 3);
    const uint32_t r2 = rol32(di14, 13) ^ rol32(di14, 15) ^ (di14 >> 10);
    di.push_back(di0 + di[i + 9] + r1 + r2);
    di0 = di1;
  }

  uint32_t initial[8];
  for (int i = 0; i < 8; ++i) initial[i] = ror32(vendor_v5::kBranch0Init[i], static_cast<int>(count));

  const uint32_t rounds[11] = {96, 1, 3, 4, 0, 6, 5, 2, 0, 7, 7};
  uint32_t state[8];
  for (int i = 0; i < 8; ++i) state[i] = initial[i];
  auto idx = [&](int k) { return static_cast<int>(rounds[k]); };
  for (uint32_t i = 0; i < rounds[0]; ++i) {
    const uint32_t base = kSeed + i;
    const uint32_t w = di[base & 127];
    const uint32_t n1 = ((state[idx(3)] ^ state[idx(4)]) & state[idx(1)]) ^ state[idx(3)];
    const uint32_t n2 = rol32(state[idx(1)], 26) ^ rol32(state[idx(1)], 21) ^ rol32(state[idx(1)], 7);
    const uint32_t n4 = w + n1 + n2 + table[base & 63] + state[idx(5)];
    const uint32_t n5 = rol32(state[idx(2)], 30) ^ rol32(state[idx(2)], 19) ^ rol32(state[idx(2)], 10);
    const uint32_t n6 = (state[idx(2)] & state[idx(6)]) | ((state[idx(2)] | state[idx(6)]) & state[idx(7)]);
    const uint32_t n7 = n5 + n6;
    const uint32_t old = state[idx(9)];
    const uint32_t last = state[7];
    for (int k = 7; k > 0; --k) state[k] = state[k - 1];
    state[0] = last;
    state[idx(10)] = n7 + n4;
    state[idx(8)] = old + n4;
  }

  std::array<uint8_t, 32> result{};
  for (int i = 0; i < 8; ++i) {
    const uint32_t value = state[i] + initial[i];
    result[i * 4 + 0] = static_cast<uint8_t>(value >> 24);
    result[i * 4 + 1] = static_cast<uint8_t>(value >> 16);
    result[i * 4 + 2] = static_cast<uint8_t>(value >> 8);
    result[i * 4 + 3] = static_cast<uint8_t>(value);
  }
  std::array<uint8_t, 16> out{};
  for (int i = 0; i < 16; ++i) out[i] = static_cast<uint8_t>(result[i] ^ result[i + 16]);
  return out;
}

bool f13V5(const Bytes& querySm3, const Bytes& bodyMd5, uint32_t ts, std::array<uint8_t, 20>& out) {
  std::array<uint8_t, 16> head{};
  switch (f13V5Variant(querySm3, bodyMd5, ts)) {
    case 5:
      head = f13V5HeadMD5(querySm3, bodyMd5, ts);
      break;
    case 12:
      head = f13V5HeadSHA(querySm3, bodyMd5, ts);
      break;
    default:
      return false;
  }
  std::memcpy(out.data(), head.data(), 16);
  const Bytes tail = f13V5Tail(head);
  std::memcpy(out.data() + 16, tail.data(), 4);
  return true;
}

// ---- helios V5 ----

std::vector<uint64_t> diffuse(const std::array<uint64_t, 4>& words) {
  std::vector<uint64_t> table{words[0]};
  uint64_t b0 = words[0];
  uint64_t b8 = words[1];
  std::vector<uint64_t> queue(words.begin() + 2, words.end());
  for (uint64_t i = 0; i < 34; ++i) {
    uint64_t x8 = ror64(b8, 8) + b0;
    x8 ^= i;
    queue.push_back(x8);
    x8 ^= ror64(b0, 61);
    table.push_back(x8);
    b0 = x8;
    b8 = queue.front();
    queue.erase(queue.begin());
  }
  return table;
}

std::string heliosV5(uint32_t ts, uint32_t random) {
  const std::string appId(vendor_v5::kAppId);
  Bytes seedInput = le32(random);
  seedInput.insert(seedInput.end(), appId.begin(), appId.end());
  const Bytes seed = md5(seedInput);
  const std::string ascii = toHex(seed);

  std::array<uint64_t, 4> words{};
  for (int i = 0; i < 4; ++i)
    words[i] = readLE64(reinterpret_cast<const uint8_t*>(ascii.data()) + i * 8);
  const std::vector<uint64_t> table = diffuse(words);

  std::string text =
      std::to_string(ts) + "-" + std::string(vendor_v5::kPlaybackLicense) + "-" + appId;
  const uint8_t padding = static_cast<uint8_t>(16 - text.size() % 16);
  text.append(padding, static_cast<char>(padding));

  Bytes out = le32(random);
  for (size_t at = 0; at + 16 <= text.size(); at += 16) {
    uint64_t a = readLE64(reinterpret_cast<const uint8_t*>(text.data()) + at);
    uint64_t b = readLE64(reinterpret_cast<const uint8_t*>(text.data()) + at + 8);
    for (int i = 0; i < 34; ++i) {
      b = table[i] ^ (a + ror64(b, 8));
      a = b ^ ror64(a, 61);
    }
    uint8_t blockBytes[16];
    putLE64(blockBytes, a);
    putLE64(blockBytes + 8, b);
    out.insert(out.end(), blockBytes, blockBytes + 16);
  }
  return toBase64(out);
}

// ---- xmxor / keyHash ----

Bytes xmxorLocal(const Bytes& data, const Bytes& key) {
  const int n = static_cast<int>(data.size());
  Bytes encoded(n, 0);
  for (int i = 0; i < n; ++i) {
    const int at = (i * 4) & 28;
    const uint8_t d0 = key[at];
    const uint8_t d1 = key[at + 1];
    uint8_t d2 = static_cast<uint8_t>(static_cast<uint8_t>((data[i] << 4) | (data[i] >> 4)) + d0);
    d2 = static_cast<uint8_t>(~d2 ^ d1);
    d2 = static_cast<uint8_t>((d2 << 3) | (d2 >> 5));
    d2 = static_cast<uint8_t>(d2 + d1);
    d2 = static_cast<uint8_t>(d2 ^ d0);
    encoded[n - i - 1] = static_cast<uint8_t>(~d2);
  }
  const uint8_t last = static_cast<uint8_t>(encoded[n - 1] ^ encoded[n - 2]);
  const uint8_t first = encoded[0];
  // 注意：Go 的 last 只是局部变量，不写回 encoded[n-1]；
  // 后面 encoded[1] 仍要用原始 encoded[n-1]。
  encoded[0] = static_cast<uint8_t>(static_cast<uint8_t>(~last) + first);
  encoded[1] = static_cast<uint8_t>((encoded[0] ^ encoded[n - 1] ^ 254) + encoded[1]);
  const uint8_t shifted = static_cast<uint8_t>((encoded[1] << 3) | (encoded[1] >> 5));
  const uint8_t fix2 = static_cast<uint8_t>((last - first) ^ (shifted ^ 2));
  encoded[2] = static_cast<uint8_t>(encoded[2] + fix2);
  for (int i = 0; i < n - 4; ++i) {
    const uint8_t sh = static_cast<uint8_t>((encoded[i + 2] << 3) | (encoded[i + 2] >> 5));
    const uint8_t temp = static_cast<uint8_t>(sh ^ encoded[i + 1] ^ static_cast<uint8_t>(i + 3));
    encoded[i + 3] = static_cast<uint8_t>(static_cast<uint8_t>(~temp) + encoded[i + 3]);
  }
  encoded[n - 1] = static_cast<uint8_t>(encoded[n - 1] ^ encoded[n - 2]);
  uint32_t sum = 0;
  for (int i = 1; i < n; ++i) sum += encoded[i];
  encoded[0] = static_cast<uint8_t>((encoded[0] ^ encoded[1]) + static_cast<uint8_t>(sum));
  return encoded;
}

void keyHashLocal(const Bytes& signKey, uint32_t random, Bytes& hashOut, Bytes& seedOut) {
  Bytes buf = signKey;
  const Bytes r = le32(random);
  buf.insert(buf.end(), r.begin(), r.end());
  buf.insert(buf.end(), signKey.begin(), signKey.end());
  hashOut = sm3(buf);
  const uint8_t d1 = static_cast<uint8_t>((random >> 16) & 255);
  uint32_t d2 = (static_cast<uint32_t>(d1) << 11) | (random >> 24);
  d2 ^= static_cast<uint32_t>(d1) >> 5;
  d2 ^= d1;
  d2 = ~d2;
  seedOut = le32(d2);
}

// ---- V5 的 AesV3 变体 ----

struct PlaybackAes {
  std::array<uint8_t, 4> con2{};
  std::array<uint8_t, 16> order{};
  std::array<std::array<uint8_t, 4>, 12> keys{};
  const uint8_t* box = nullptr;

  using Rows = std::array<std::array<uint8_t, 4>, 4>;

  void addCon(Rows& s, int keyOffset) const {
    for (int i = 0; i < 4; ++i)
      for (int j = 0; j < 4; ++j) s[i][j] ^= keys[keyOffset + i][con2[j]];
  }
  void substitute(Rows& s) const {
    for (int i = 0; i < 4; ++i)
      for (int j = 0; j < 4; ++j) s[i][j] = box[s[i][j]];
    const Rows old = s;
    for (int i = 0; i < 4; ++i) s[i] = old[con2[i]];
  }
  void shift(Rows& s) const {
    std::array<uint8_t, 16> flat{};
    for (int i = 0; i < 4; ++i)
      for (int j = 0; j < 4; ++j) flat[i * 4 + j] = s[i][j];
    for (int i = 0; i < 16; ++i) s[i / 4][i % 4] = flat[order[i]];
  }
  static void shiftCon(Rows& s, const std::array<uint8_t, 4>& con) {
    const Rows old = s;
    for (int i = 0; i < 4; ++i)
      for (int j = 0; j < 4; ++j) s[i][j] = old[i][con[j]];
  }
  static void mixColumns(Rows& s) {
    auto xt = [](uint8_t x) {
      const uint8_t v = static_cast<uint8_t>(x << 1);
      return static_cast<uint8_t>((x & 128) != 0 ? v ^ 0x1b : v);
    };
    for (int i = 0; i < 4; ++i) {
      const uint8_t t = static_cast<uint8_t>(s[0][i] ^ s[1][i] ^ s[2][i] ^ s[3][i]);
      const uint8_t u = s[0][i];
      s[0][i] = static_cast<uint8_t>(s[0][i] ^ t ^ xt(static_cast<uint8_t>(s[0][i] ^ s[1][i])));
      s[1][i] = static_cast<uint8_t>(s[1][i] ^ t ^ xt(static_cast<uint8_t>(s[1][i] ^ s[2][i])));
      s[2][i] = static_cast<uint8_t>(s[2][i] ^ t ^ xt(static_cast<uint8_t>(s[2][i] ^ s[3][i])));
      s[3][i] = static_cast<uint8_t>(s[3][i] ^ t ^ xt(static_cast<uint8_t>(s[3][i] ^ u)));
    }
  }

  Bytes block(const Bytes& value) const {
    Rows s{};
    for (int i = 0; i < 4; ++i)
      for (int j = 0; j < 4; ++j) s[i][j] = value[i * 4 + j];
    addCon(s, 0);
    for (int i = 1; i < 3; ++i) {
      substitute(s);
      shift(s);
      if (i == 1) {
        shiftCon(s, con2);
        mixColumns(s);
      }
      addCon(s, i * 4);
    }
    for (int i = 0; i < 4; ++i)
      for (int j = 0; j < 4; ++j) s[i][j] ^= keys[4 + i][j];
    Bytes out;
    out.reserve(16);
    for (int i = 0; i < 4; ++i)
      for (int j = 0; j < 4; ++j) out.push_back(s[i][j]);
    return out;
  }
};

std::array<std::array<uint8_t, 4>, 12> expandAesWith(const Bytes& key, uint32_t init,
                                                     const uint8_t* box) {
  Bytes expanded;
  expanded.reserve(48);
  const Bytes le = le32(init);
  for (int i = 0; i < 4; ++i) expanded.insert(expanded.end(), le.begin(), le.end());
  for (int i = 0; i < 16; ++i) expanded[i] ^= key[i];
  expanded.resize(48, 0);
  uint32_t rounds = 8;
  for (int i = 4; i < 12; ++i) {
    const int at = 4 * (i - 1);
    uint8_t a = expanded[at], b = expanded[at + 1], c = expanded[at + 2], d = expanded[at + 3];
    if ((i & 3) == 0) {
      const uint8_t t = static_cast<uint8_t>(((init >> (rounds & 24)) ^ box[b]) & 255);
      b = box[c];
      c = box[d];
      d = box[a];
      a = t;
    }
    rounds += 2;
    expanded[at + 4] = static_cast<uint8_t>(a ^ expanded[at - 12]);
    expanded[at + 5] = static_cast<uint8_t>(b ^ expanded[at - 11]);
    expanded[at + 6] = static_cast<uint8_t>(c ^ expanded[at - 10]);
    expanded[at + 7] = static_cast<uint8_t>(d ^ expanded[at - 9]);
  }
  std::array<std::array<uint8_t, 4>, 12> keys{};
  for (int i = 0; i < 12; ++i)
    for (int j = 0; j < 4; ++j) keys[i][j] = expanded[i * 4 + j];
  return keys;
}

Bytes encryptPlaybackV5(const Bytes& data, const Bytes& key, const Bytes& iv, uint32_t timestamp) {
  const int word = static_cast<int>(timestamp & 3);
  const uint8_t* box = vendor_v5::kPlaybackSbox + word * 256;
  const uint32_t initial = vendor_v5::kPlaybackInitWords[word];

  PlaybackAes cipher;
  for (int i = 0; i < 4; ++i)
    cipher.con2[i] = static_cast<uint8_t>(vendor_v5::kPlaybackCon2[word][i]);
  for (int i = 0; i < 16; ++i)
    cipher.order[i] = static_cast<uint8_t>(vendor_v5::kPlaybackOrder[word][i]);
  cipher.box = box;
  cipher.keys = expandAesWith(key, initial, box);

  const uint8_t wire[8] = {6, 5, 3, 4, 2, 7, 1, 0};
  const uint8_t compact[8] = {1, 7, 3, 6, 2, 0, 4, 5};
  uint8_t plain[32] = {0};
  for (int i = 0; i < 31; ++i) {
    for (int j = 0; j < 8; ++j) {
      const int at = i * 8 + j;
      if (at < static_cast<int>(data.size())) {
        plain[i] |= static_cast<uint8_t>(((data[at] >> wire[j]) & 1) << compact[j]);
      }
    }
  }
  plain[31] = 1;

  const Bytes iv16(iv.begin(), iv.begin() + 16);
  const Bytes first = cipher.block(xorRepeat(Bytes(plain, plain + 16), iv16));
  const Bytes second = cipher.block(xorRepeat(Bytes(plain + 16, plain + 32), first));
  Bytes bits = first;
  bits.insert(bits.end(), second.begin(), second.end());

  Bytes out = data;
  for (int i = 0; i < 31; ++i) {
    for (int j = 0; j < 8; ++j) {
      const int at = i * 8 + j;
      if (at < static_cast<int>(out.size())) {
        const uint8_t mask = static_cast<uint8_t>(~(1u << wire[j]));
        out[at] = static_cast<uint8_t>((out[at] & mask) |
                                       (((bits[i] >> compact[j]) & 1) << wire[j]));
      }
    }
  }
  Bytes result;
  result.push_back(bits[31]);
  result.insert(result.end(), out.begin(), out.end());
  return result;
}

// ---- medusa V5 ----

constexpr char kNotSet[] = "!notset!";
constexpr int64_t kUnsetInt = -999999;
constexpr int64_t kUnsetCounter = 694367;
constexpr int64_t kMedusaDeviceStatus = 369;
constexpr int64_t kMedusaEmulatorStatus = 377;
constexpr int64_t kMedusaInstallAnchor = 1795440816000;
constexpr char kNoPerm[] = "!noperm!";
constexpr int64_t kNoPermInt = -888888;
constexpr int64_t kClock18 = 766353820;
constexpr int64_t kClock19 = 16;
constexpr int64_t kClock20 = -1072050540;

Bytes protoEmpty(int tag) {
  Bytes out = pb::varint((static_cast<uint64_t>(tag) << 3) | 2);
  out.push_back(0);
  return out;
}

// query 中的取值（query 已编码；device_type/brand/version_name 均为安全字符）
std::string queryValue(const std::string& query, const std::string& key) {
  const std::string prefix = key + "=";
  size_t at = 0;
  while (true) {
    const size_t start = query.find(prefix, at);
    if (start == std::string::npos) return "";
    if (start == 0 || query[start - 1] == '&') {
      size_t end = query.find('&', start);
      if (end == std::string::npos) end = query.size();
      return query.substr(start + prefix.size(), end - start - prefix.size());
    }
    at = start + 1;
  }
}

// medusaDeviceOf：由 query 描述的设备派生稳定的存储/内存值
struct MedusaDeviceEnv {
  std::string appVersion, model, brand, osVersion;
  int64_t installMillis = 0;
  float storageGB = 0, storageFreeGB = 0, memoryGB = 0, memoryFreeGB = 0;
};

bool medusaDeviceOf(const std::string& query, const std::string& deviceId, MedusaDeviceEnv& out) {
  const std::string model = queryValue(query, "device_type");
  if (model.empty()) return false;
  Bytes input;
  const std::string prefix = "medusa-device";
  input.insert(input.end(), prefix.begin(), prefix.end());
  input.push_back(0);
  input.insert(input.end(), deviceId.begin(), deviceId.end());
  const std::array<uint8_t, 32> h = sha256Local(input);
  auto pick = [&](int slot, uint32_t n) { return readU32LE(Bytes(h.data() + slot * 4, h.data() + slot * 4 + 4), 0) % n; };
  static const float kStorage[5] = {106.83f, 108.57f, 229.36f, 233.91f, 487.62f};
  static const float kMemory[4] = {5.37f, 7.42f, 11.18f, 15.07f};
  const float storage = kStorage[pick(0, 5)] + static_cast<float>(pick(1, 400)) / 1000.0f;
  const float memory = kMemory[pick(2, 4)] + static_cast<float>(pick(3, 90)) / 1000.0f;
  constexpr int64_t kDay = 24 * 60 * 60 * 1000;
  out.appVersion = queryValue(query, "version_name");
  out.model = model;
  out.brand = queryValue(query, "device_brand");
  out.osVersion = queryValue(query, "os_version");
  out.installMillis = kMedusaInstallAnchor - kDay - static_cast<int64_t>(pick(4, 20)) * kDay;
  out.storageGB = storage;
  out.storageFreeGB = storage * (0.25f + static_cast<float>(pick(5, 500)) / 1000.0f);
  out.memoryGB = memory;
  out.memoryFreeGB = 0.35f + static_cast<float>(pick(6, 900)) / 1000.0f;
  return true;
}

// medusa 的进程/环境参数。live 路径全部用捕获的常量；单测从官方向量喂入。
struct MedusaEnvParams {
  int64_t launchMillis = 0;
  int64_t pid = 0;
  int64_t ppid = 0;
  int64_t clock18 = kClock18;
  int64_t clock19 = kClock19;
  int64_t clock20 = kClock20;
  std::string channel = "xiaomi_8662_64";
  int64_t unH = 2398682137;
  int64_t sts = 27;
  int64_t fkd = 1963693275;
  int64_t pd = 1442983616;
  std::string lp = "2|520830913092|521433182354|2078052786776|1081701896";
  std::string fl = "0|0|2523408538|2586339478|997724116|0|0|0|0|606600138";
  int64_t status = kMedusaDeviceStatus;
};

std::string medusaV5Json(const MedusaEnvParams& env) {
  return R"({"cmr":16777216,"cmr2":16777216,"un_h":)" + std::to_string(env.unH) +
         R"(,"vpn":0,"sts":)" + std::to_string(env.sts) + R"(,"kd":0,"fkd":)" +
         std::to_string(env.fkd) + R"(,"pd":)" + std::to_string(env.pd) + R"(,"lp":")" +
         env.lp + R"(","fl":")" + env.fl + R"(","dyn":"","do":0,"tk":true})";
}

// 环境字段 12：真机布局
Bytes medusaV5DeviceBlock(const std::string& deviceId, const MedusaDeviceEnv& d,
                          int64_t nowMillis, int64_t launchMillis) {
  auto strField = [](int tag, const std::string& s) {
    return pb::fieldString(tag, s.empty() ? std::string(kNotSet) : s);
  };
  Bytes out = pb::fieldSint(1, 1);
  const Bytes fields[] = {
      pb::fieldString(3, std::string(vendor_v5::kAppId)),
      pb::fieldString(4, deviceId),
      pb::fieldString(5, kNotSet),
      pb::fieldString(6, kNoPerm),
      pb::fieldSint(7, kNoPermInt),
      pb::fieldSint(8, kNoPermInt),
      pb::fieldSint(9, 2),
      pb::fieldSint(10, kNoPermInt),
      pb::fieldString(11, kNotSet),
      pb::fieldString(12, "Asia/Shanghai,8"),
      pb::fieldString(13, "zh_CN"),
      pb::fieldSint(14, 8),
      pb::fieldFloat(16, d.storageGB),
      pb::fieldFloat(17, d.storageFreeGB),
      pb::fieldFloat(18, d.memoryGB),
      pb::fieldFloat(19, d.memoryFreeGB),
      pb::fieldFloat(20, d.storageGB * 2),
      pb::fieldFloat(21, d.storageFreeGB * 2),
      strField(22, d.osVersion),
      pb::fieldSint(23, 60),
      pb::fieldSint(24, 10),
      pb::fieldSint(25, d.installMillis),
      pb::fieldSint(26, launchMillis + 540),
      pb::fieldSint(27, d.installMillis),
      pb::fieldSint(28, nowMillis),
      pb::fieldSint(29, 1),
      strField(30, d.model),
      strField(31, d.brand),
      pb::fieldString(32, kNotSet),
      pb::fieldString(33, kNotSet),
      pb::fieldString(34, kNotSet),
      strField(35, d.brand),
      pb::fieldString(36, kNotSet),
      pb::fieldSint(38, 3),
      pb::fieldSint(40, launchMillis),
  };
  for (const auto& p : fields) out = concat(out, p);
  return out;
}

// 环境字段 12：模拟器布局
Bytes medusaV5DeviceEmulator(const std::string& deviceId, int64_t launchMillis) {
  Bytes out = pb::fieldSint(1, 1);
  out = concat(out, pb::fieldString(3, std::string(vendor_v5::kAppId)));
  out = concat(out, pb::fieldString(4, deviceId));
  for (uint32_t tag = 5; tag <= 40; ++tag) {
    if (tag == 5 || tag == 6 || (tag >= 11 && tag <= 13) || tag == 15 || tag == 22 ||
        (tag >= 30 && tag <= 37)) {
      out = concat(out, pb::fieldString(static_cast<int>(tag), kNotSet));
    } else if ((tag >= 7 && tag <= 10) || tag == 14 || (tag >= 23 && tag <= 25) || tag == 27 ||
               tag == 29 || tag == 38) {
      out = concat(out, pb::fieldSint(static_cast<int>(tag), kUnsetInt));
    } else if (tag >= 16 && tag <= 21) {
      out = concat(out, pb::fieldFloat(static_cast<int>(tag), static_cast<float>(kUnsetInt)));
    } else if (tag == 26 || tag == 28 || tag == 40) {
      out = concat(out, pb::fieldSint(static_cast<int>(tag), launchMillis));
    }
  }
  return out;
}

Bytes medusaV5Env(uint32_t ts, const std::string& deviceId, const MedusaDeviceEnv* device,
                  const MedusaEnvParams& env, uint32_t messageRandom) {
  if (device != nullptr) {
    int64_t uptime = static_cast<int64_t>(ts) - env.launchMillis / 1000;
    if (uptime < 1) uptime = 1;
    const std::string version =
        device->appVersion.empty() ? std::string(kNotSet) : device->appVersion;
    return concat(
        pb::fieldSint(1, uptime),
        concat(pb::fieldString(6, "v04.10.03.04-bugfix"),
               concat(pb::fieldSint(7, env.pid),
                      concat(pb::fieldString(8, env.channel),
                             concat(pb::fieldBytes(
                                        12,
                                        medusaV5DeviceBlock(deviceId, *device,
                                                            static_cast<int64_t>(ts) * 1000 +
                                                                messageRandom % 1000,
                                                            env.launchMillis)),
                                    concat(protoEmpty(13),
                                           concat(pb::fieldString(14, version),
                                                  concat(pb::fieldSint(15, env.ppid),
                                                         concat(pb::fieldSint(18, static_cast<int64_t>(ts) + env.clock18),
                                                                concat(pb::fieldSint(19, static_cast<int64_t>(ts) + env.clock19),
                                                                       pb::fieldSint(20, static_cast<int64_t>(ts) + env.clock20))))))))));
  }
  return concat(
      pb::fieldString(6, "v04.10.03.04-bugfix"),
      concat(pb::fieldSint(7, env.pid),
             concat(pb::fieldString(8, env.channel),
                    concat(pb::fieldBytes(12, medusaV5DeviceEmulator(deviceId, env.launchMillis)),
                           concat(protoEmpty(13),
                                  concat(pb::fieldString(14, kNotSet),
                                         concat(pb::fieldSint(15, env.ppid),
                                                concat(pb::fieldSint(18, static_cast<int64_t>(ts) + env.clock18),
                                                       concat(pb::fieldSint(19, static_cast<int64_t>(ts) + env.clock19),
                                                              pb::fieldSint(20, static_cast<int64_t>(ts) + env.clock20)))))))));
}

Bytes medusaV5Message(const Bytes& querySm3, const Bytes& digest, uint32_t ts,
                      const std::string& deviceId, const MedusaDeviceEnv* device,
                      const MedusaEnvParams& env, uint32_t messageRandom,
                      int64_t medusaCount) {
  Bytes counters;
  if (device != nullptr) {
    counters = concat(pb::fieldSint(1, medusaCount),
                      concat(pb::fieldSint(2, 5),
                             concat(pb::fieldSint(3, kUnsetCounter), pb::fieldSint(5, kUnsetCounter))));
  } else {
    counters = concat(pb::fieldSint(1, kUnsetCounter),
                      concat(pb::fieldSint(2, kUnsetCounter),
                             concat(pb::fieldSint(3, kUnsetCounter), pb::fieldSint(5, kUnsetCounter))));
  }
  const Bytes magic = fromHex(vendor_v5::kPlaybackMagicHex);
  const Bytes flags = device != nullptr ? Bytes{0x04, 0x05, 0, 0, 0, 0, 0, 0}
                                        : Bytes{0x08, 0, 0, 0, 0, 0, 0, 0};

  Bytes out = pb::fieldBytes(1, magic);
  out = concat(out, pb::fieldSint(2, 5));
  out = concat(out, pb::fieldSint(3, static_cast<int64_t>(messageRandom)));
  out = concat(out, pb::fieldString(4, std::string(vendor_v5::kAppId)));
  out = concat(out, pb::fieldString(5, deviceId));
  out = concat(out, pb::fieldString(6, std::string(vendor_v5::kPlaybackLicense)));
  if (device != nullptr) {
    out = concat(out, pb::fieldString(7, device->appVersion));
  }
  out = concat(out, pb::fieldString(8, "v04.10.03-ml-android"));
  out = concat(out, pb::fieldSint(9, 0x040a0300));
  out = concat(out, pb::fieldBytes(10, flags));
  out = concat(out, pb::fieldSint(12, static_cast<int64_t>(ts)));
  out = concat(out, pb::fieldBytes(13, digest));
  out = concat(out, pb::fieldBytes(14, Bytes(querySm3.begin(), querySm3.begin() + 6)));
  out = concat(out, pb::fieldBytes(15, counters));
  out = concat(out, pb::fieldSint(17, static_cast<int64_t>(ts)));
  out = concat(out, pb::fieldString(20, "none"));
  out = concat(out, pb::fieldSint(21, env.status));
  out = concat(out,
               pb::fieldBytes(23, medusaV5Env(ts, deviceId, device, env, messageRandom)));
  out = concat(out, pb::fieldString(24, medusaV5Json(env)));
  return out;
}

std::string sealMedusaV5(const Bytes& message, const Bytes& querySm3, const Bytes& digest,
                         uint32_t ts, uint32_t keyRandom, uint32_t packedRandom) {
  const Bytes signKey = fromHex(vendor_v5::kPlaybackSignKeyHex);
  Bytes hash, seed;
  keyHashLocal(signKey, keyRandom, hash, seed);

  // flags 由调用方作为前缀传入（message 前缀）
  Bytes transformed = message;  // 此时 message = flags + xmxor 待做？——见 assembleMedusaV5
  // 说明：assembleMedusaV5 已把 flags 与 xmxor 结果拼好，这里只做后续三步。
  for (size_t i = 0, j = transformed.size() - 1; i < j; ++i, --j) {
    std::swap(transformed[i], transformed[j]);
  }
  for (size_t i = 0; i < transformed.size(); ++i) {
    transformed[i] ^= seed[(~i) & 3];
  }
  const uint32_t check = 0x18000001u | static_cast<uint32_t>(querySm3[0] & 63) << 14 |
                         static_cast<uint32_t>(digest[0] & 63) << 8;
  Bytes packed;
  packed.push_back(0xca);
  const Bytes pr = le32(packedRandom);
  packed.insert(packed.end(), pr.begin(), pr.end());
  const Bytes cb = le32(check);
  packed.insert(packed.end(), cb.begin(), cb.end());
  packed.insert(packed.end(), transformed.begin(), transformed.end());
  packed.push_back(static_cast<uint8_t>(keyRandom >> 16));
  packed.push_back(static_cast<uint8_t>(keyRandom >> 24));

  const Bytes key = md5(Bytes(signKey.begin(), signKey.begin() + 16));
  const Bytes iv = md5(Bytes(signKey.begin() + 16, signKey.end()));
  const Bytes encrypted = encryptPlaybackV5(packed, key, iv, ts);

  const Bytes magic = fromHex(vendor_v5::kPlaybackMagicHex);
  Bytes prefix = concat(le32(5), magic);
  for (size_t i = 0; i < prefix.size(); ++i) {
    prefix[i] ^= static_cast<uint8_t>(ts >> (static_cast<uint32_t>(i & 3) * 8));
  }
  Bytes out = prefix;
  out.push_back(static_cast<uint8_t>(keyRandom));
  out.push_back(static_cast<uint8_t>(keyRandom >> 8));
  out.push_back(0);
  out.push_back(1);
  out.insert(out.end(), encrypted.begin(), encrypted.end());
  return toBase64(out);
}

std::string assembleMedusaV5(const Bytes& message, const Bytes& flags, const Bytes& querySm3,
                             const Bytes& digest, uint32_t ts, uint32_t keyRandom,
                             uint32_t packedRandom) {
  const Bytes signKey = fromHex(vendor_v5::kPlaybackSignKeyHex);
  Bytes hash, seed;
  keyHashLocal(signKey, keyRandom, hash, seed);

  Bytes transformed = flags;
  const Bytes xored = xmxorLocal(message, hash);
  transformed.insert(transformed.end(), xored.begin(), xored.end());
  return sealMedusaV5(transformed, querySm3, digest, ts, keyRandom, packedRandom);
}

}  // namespace

std::optional<PlaybackV5Request> playbackV5Sign(const QueryValues& pairs, int64_t nowMillis,
                                                const Bytes& body) {
  const uint32_t ts = static_cast<uint32_t>(nowMillis / 1000);
  const Bytes bodyMd5 = md5(body);

  // 进程级 medusa 环境：首次使用时固定
  static int64_t launchMillis = 0;
  static int64_t pid = 0;
  static int64_t ppid = 0;
  static int64_t medusaCount = 0;
  if (launchMillis == 0) {
    launchMillis = nowMillis;
    uint64_t seed = static_cast<uint64_t>(nowMillis);
    seed ^= seed >> 12;
    seed *= 0x9e3779b97f4a7c15ull;
    pid = 3000 + static_cast<int64_t>(seed % 25000);
    ppid = 500 + static_cast<int64_t>((seed / 25000) % 700);
    medusaCount = 20 + static_cast<int64_t>(seed % 100);
  }

  QueryValues withTicket = pairs;
  int slot = -1;
  for (size_t i = 0; i < withTicket.size(); ++i) {
    if (withTicket[i].first == "_rticket") {
      slot = static_cast<int>(i);
      break;
    }
  }
  if (slot < 0) {
    withTicket.emplace_back("_rticket", "");
    slot = static_cast<int>(withTicket.size()) - 1;
  }

  for (int64_t offset = 0; offset < 1024; ++offset) {
    withTicket[slot].second = std::to_string(nowMillis + offset);
    const std::string query = encodeQuery(withTicket);
    const Bytes querySm3 = sm3(query);

    std::array<uint8_t, 20> digest{};
    if (!f13V5(querySm3, bodyMd5, ts, digest)) continue;

    // 三个 31 位 rand() + helios 随机数（xorshift 派生，仅作随机源）
    uint64_t rng = static_cast<uint64_t>(nowMillis) ^ 0x243f6a8885a308d3ull;
    auto next64 = [&rng]() {
      rng ^= rng << 13;
      rng ^= rng >> 7;
      rng ^= rng << 17;
      return rng;
    };
    const uint32_t messageRandom = static_cast<uint32_t>(next64() >> 33) & 0x7fffffffu;
    const uint32_t keyRandom = static_cast<uint32_t>(next64() >> 33) & 0x7fffffffu;
    const uint32_t packedRandom = static_cast<uint32_t>(next64() >> 33) & 0x7fffffffu;
    const uint32_t heliosRandom = static_cast<uint32_t>(next64() >> 32);

    std::string deviceId;
    for (const auto& kv : withTicket) {
      if (kv.first == "device_id") {
        deviceId = kv.second;
        break;
      }
    }

    MedusaDeviceEnv device;
    const bool hasDevice = medusaDeviceOf(query, deviceId, device);
    const MedusaDeviceEnv* devicePtr = hasDevice ? &device : nullptr;

    MedusaEnvParams envParams;
    envParams.launchMillis = launchMillis;
    envParams.pid = pid;
    envParams.ppid = ppid;
    envParams.status = hasDevice ? kMedusaDeviceStatus : kMedusaEmulatorStatus;

    const Bytes digestBytes(digest.begin(), digest.end());
    const std::string medusa =
        assembleMedusaV5(medusaV5Message(querySm3, digestBytes, ts, deviceId, devicePtr,
                                         envParams, messageRandom, ++medusaCount),
                         hasDevice ? Bytes{0x04, 0x05, 0, 0, 0, 0, 0, 0}
                                   : Bytes{0x08, 0, 0, 0, 0, 0, 0, 0},
                         querySm3, digestBytes, ts, keyRandom, packedRandom);

    PlaybackV5Request request;
    request.query = query;
    request.headers.emplace_back("x-khronos", std::to_string(ts));
    request.headers.emplace_back("x-helios", heliosV5(ts, heliosRandom));
    request.headers.emplace_back("x-medusa", medusa);
    request.headers.emplace_back("Content-Type", "application/json; charset=utf-8");
    request.headers.emplace_back("x-ss-stub", md5HexUpper(body));
    return request;
  }
  return std::nullopt;
}

// ---------------------------------------------------------------- 单测钩子

bool f13V5TicketForTest(const Bytes& querySm3, const Bytes& bodyMd5, uint32_t ts, Bytes& out) {
  std::array<uint8_t, 20> digest{};
  if (!f13V5(querySm3, bodyMd5, ts, digest)) return false;
  out.assign(digest.begin(), digest.end());
  return true;
}

Bytes f13V5TailForTest(const Bytes& head) {
  std::array<uint8_t, 16> h{};
  if (head.size() != 16) throw std::runtime_error("f13 head 必须 16 字节");
  std::memcpy(h.data(), head.data(), 16);
  return f13V5Tail(h);
}

std::string heliosV5ForTest(uint32_t ts, uint32_t random) { return heliosV5(ts, random); }

std::string medusaV5VectorForTest(const std::string& query, const std::string& deviceId,
                                  const Bytes& body, uint32_t ts,
                                  const MedusaVectorEnv& vectorEnv, uint32_t messageRandom,
                                  uint32_t keyRandom, uint32_t packedRandom) {
  const Bytes querySm3 = sm3(Bytes(query.begin(), query.end()));
  const Bytes bodyMd5 = body.empty() ? Bytes(16, 0) : md5(body);
  std::array<uint8_t, 20> digestArr{};
  if (!f13V5(querySm3, bodyMd5, ts, digestArr)) {
    throw std::runtime_error("f13 分支不可用（官方向量应只覆盖变体 5/12）");
  }
  const Bytes digest(digestArr.begin(), digestArr.end());

  MedusaEnvParams env;
  env.launchMillis = vectorEnv.launchMillis;
  env.pid = vectorEnv.pid;
  env.ppid = vectorEnv.ppid;
  env.clock18 = vectorEnv.clock18;
  env.clock19 = vectorEnv.clock19;
  env.clock20 = vectorEnv.clock20;
  env.channel = vectorEnv.channel;
  env.unH = vectorEnv.unH;
  env.sts = vectorEnv.sts;
  env.fkd = vectorEnv.fkd;
  env.pd = vectorEnv.pd;
  env.lp = vectorEnv.lp;
  env.fl = vectorEnv.fl;
  env.status = vectorEnv.status;

  const Bytes message =
      medusaV5Message(querySm3, digest, ts, deviceId, nullptr, env, messageRandom, 0);
  const Bytes flags{0x08, 0, 0, 0, 0, 0, 0, 0};
  return assembleMedusaV5(message, flags, querySm3, digest, ts, keyRandom, packedRandom);
}

}  // namespace hongguo
