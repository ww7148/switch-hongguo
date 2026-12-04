// SPDX-License-Identifier: GPL-3.0-only
//
// 匿名设备注册（guest registration）。移植自 openhongguo 的
// register.go / device.go / tt_encrypt.go。
//
// App 的完整 API（video_detail/v1、multi_video_model/player/v1 等）要求
// 一份"服务器认识"的设备档案：iid/device_id 由注册端点分配，后续每个
// 请求都带上。档案落盘持久化，一次注册长期复用；注册失败抛异常。
#pragma once

#include <optional>
#include <string>

#include "hongguo/http.hpp"

namespace hongguo {

struct GuestProfile {
  // 本地生成的安装标识（注册时上送）
  std::string cdid;
  std::string openudid;
  std::string clientudid;
  std::string oaid;
  std::string reqId;
  // 服务端分配（注册返回），之后每个请求都要出示
  std::string deviceId;
  std::string installId;
  // 注册响应的 Cookie，后续请求原样带上
  std::string ttReq;
  std::string storeRegion;
  std::string storeRegionSrc;

  bool valid() const { return !deviceId.empty() && deviceId != "0"; }
  // guestCookie：与 openhongguo client.go 一致
  std::string cookie() const;
};

// 从 JSON 文件读取/写入档案。读失败返回 std::nullopt。
std::optional<GuestProfile> loadGuestProfile(const std::string& path);
bool saveGuestProfile(const std::string& path, const GuestProfile& profile);

// 走注册端点拿一份新档案。网络/响应异常时抛 std::runtime_error。
GuestProfile registerGuestDevice(Http& http);

// 内置默认档案：一台已验证可用的注册设备（ohg 协议注册，长期复用）。
// 2026-12-04 起服务端对**新注册**的匿名设备一律 110001，注册通道不可靠，
// 内置这份实测凭证作为首选；它被封禁后由注册通道接管（或换包更新）。
GuestProfile defaultGuestProfile();

// 加载已有档案；没有或不完整就注册一份并落盘。
// path 为空时只在内存里注册（不落盘）。
GuestProfile ensureGuestProfile(Http& http, const std::string& path);

}  // namespace hongguo
