// SPDX-License-Identifier: GPL-3.0-only
//
// 播放协议 v04.10.03（V5）签名器。移植自 openhongguo 的 Go 还原实现
// （internal/protocol/sign/{playback_v5,medusa_v5,f13_v5,helios_v5,aes}.go）。
//
// 与旧签名（signer.cpp）的关系：旧链路的 x-gorgon/x-ladon/x-argus 仍可服务
// 搜索与剧集详情，但播放接口自 2026-11 起只接受 V5 的 x-helios/x-medusa。
#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "hongguo/signer.hpp"

namespace hongguo {

// V5 播放签名。输入为有序查询对（含空的 _rticket 槽位）与 gzip 请求体。
// 返回 URL 查询串（_rticket 已就地填写）与签名头。
struct PlaybackV5Request {
  std::string query;
  HeaderList headers;
};

// pairs 为 PlaybackV5Pairs 顺序的键值对，_rticket 允许为空占位。
// body 为实际发送的 gzip 请求体（签名与发送必须是同一份字节）。
// 返回 std::nullopt 表示 1024 次票据抖动均落在未实现的 f13 分支（极罕见）。
std::optional<PlaybackV5Request> playbackV5Sign(const QueryValues& pairs,
                                                int64_t nowMillis, const Bytes& body);

// ---- 以下仅为单测暴露（与 signer.hpp 的做法一致；live 路径不使用）----

// f13 票据：querySm3(32B) + bodyMd5(16B) + ts → 20 字节（16 head + 4 tail）。
// 仅实现变体 5/12（与 Go f13V5Supported 一致），其余返回 false。
bool f13V5TicketForTest(const Bytes& querySm3, const Bytes& bodyMd5, uint32_t ts, Bytes& out);

// f13 tail：16 字节 head → 4 字节 tail。
Bytes f13V5TailForTest(const Bytes& head);

// helios V5：ts + 31 位随机数 → base64。
std::string heliosV5ForTest(uint32_t ts, uint32_t random);

// medusa 官方向量的环境参数（对应 medusa_v5.tsv 的 MedusaEnv JSON）。
struct MedusaVectorEnv {
  int64_t launchMillis = 0;
  int64_t pid = 0;
  int64_t ppid = 0;
  int64_t clock18 = 0;
  int64_t clock19 = 0;
  int64_t clock20 = 0;
  std::string channel;
  int64_t unH = 0;
  int64_t sts = 0;
  int64_t fkd = 0;
  int64_t pd = 0;
  std::string lp;
  std::string fl;
  int64_t status = 0;  // 向量为 377（模拟器布局）
};

// medusa V5（模拟器布局，与官方 medusa_v5.tsv 向量对应）。
std::string medusaV5VectorForTest(const std::string& query, const std::string& deviceId,
                                  const Bytes& body, uint32_t ts,
                                  const MedusaVectorEnv& env, uint32_t messageRandom,
                                  uint32_t keyRandom, uint32_t packedRandom);

}  // namespace hongguo
