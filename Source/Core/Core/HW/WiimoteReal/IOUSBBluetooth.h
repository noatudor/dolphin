// Copyright 2026 Dolphin Emulator Project
// SPDX-License-Identifier: GPL-2.0-or-later

#pragma once

// Real Wii Remotes through a USB Bluetooth adapter driven directly by Dolphin.
//
// A minimal Bluetooth host (HCI + the two HID L2CAP channels) runs on top of
// LibUSBBluetoothAdapter, so the operating system's Bluetooth stack is never involved.
// This makes Wii Remotes usable where the OS stack cannot handle them, e.g. third-party
// remotes on macOS, and doesn't require pairing them with the OS.

#if defined(__LIBUSB__)

#include <memory>
#include <string>

#include "Core/HW/WiimoteReal/WiimoteReal.h"

namespace WiimoteReal
{
class USBBluetoothHost;
struct USBBluetoothLink;

class WiimoteUSBBluetooth final : public Wiimote
{
public:
  WiimoteUSBBluetooth(std::shared_ptr<USBBluetoothHost> host,
                      std::shared_ptr<USBBluetoothLink> link);
  ~WiimoteUSBBluetooth() override;

  std::string GetId() const override;

protected:
  bool ConnectInternal() override;
  void DisconnectInternal() override;
  bool IsConnected() const override;
  void IOWakeup() override;
  int IORead(u8* buf) override;
  int IOWrite(const u8* buf, size_t len) override;

private:
  const std::shared_ptr<USBBluetoothHost> m_host;
  const std::shared_ptr<USBBluetoothLink> m_link;
};

class WiimoteScannerUSBBluetooth final : public WiimoteScannerBackend
{
public:
  WiimoteScannerUSBBluetooth();
  ~WiimoteScannerUSBBluetooth() override;

  void Update() override;
  void RequestStopSearching() override {}
  FindResults FindNewWiimotes() override;
  FindResults FindAttachedWiimotes() override;

private:
  std::shared_ptr<USBBluetoothHost> m_host;
};
}  // namespace WiimoteReal

#else
#include "Core/HW/WiimoteReal/IODummy.h"
namespace WiimoteReal
{
using WiimoteScannerUSBBluetooth = WiimoteScannerDummy;
}
#endif
