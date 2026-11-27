// Copyright 2026 Dolphin Emulator Project
// SPDX-License-Identifier: GPL-2.0-or-later

#include "Core/HW/WiimoteReal/IOUSBBluetooth.h"

#if defined(__LIBUSB__)

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstring>
#include <deque>
#include <map>
#include <mutex>
#include <optional>
#include <ranges>
#include <span>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include <fmt/format.h>
#include <fmt/ranges.h>

#include "Common/BitUtils.h"
#include "Common/Flag.h"
#include "Common/Logging/Log.h"
#include "Common/Network.h"
#include "Common/StringUtil.h"
#include "Common/Thread.h"

#include "Core/Config/MainSettings.h"
#include "Core/IOS/USB/Bluetooth/LibUSBBluetoothAdapter.h"
#include "Core/IOS/USB/Bluetooth/hci.h"
#include "Core/IOS/USB/Bluetooth/l2cap.h"

namespace WiimoteReal
{
using namespace std::chrono_literals;

namespace
{
constexpr u8 ACL_DATA_OUT_ENDPOINT = 0x02;

// HID transaction header bytes (DATA | input/output) as sent on the interrupt channel.
// Dolphin's Wiimote class uses WR_SET_REPORT, which differs per platform, so the first byte of
// every report is translated between the two.
constexpr u8 HID_DATA_INPUT = 0xa1;
constexpr u8 HID_DATA_OUTPUT = 0xa2;

constexpr u16 CONTROL_CHANNEL_CID = 0x0040;
constexpr u16 INTERRUPT_CHANNEL_CID = 0x0041;

// Bluetooth allows up to seven active connections per controller.
constexpr size_t MAX_CONNECTIONS = 7;

// Outgoing ACL packets wait here while the controller has no free buffers.
// Only speaker data can produce this many; newer packets are dropped beyond the limit.
constexpr size_t MAX_QUEUED_ACL_PACKETS = 64;

// Paging and inquiring keep the radio busy, during which the adapter can't page-scan.
// Remotes reconnecting on a button press only get through while page scan runs,
// so the radio is left idle most of the time.
constexpr auto PAGE_INTERVAL = 4s;
constexpr auto PAGE_TIMEOUT_GUARD = 4s;
constexpr auto INQUIRY_INTERVAL = 20s;
constexpr auto INQUIRY_TIMEOUT_GUARD = 6s;
constexpr auto ADAPTER_RETRY_INTERVAL = 2s;
// A remote that reconnects on its own opens the HID channels itself. If it doesn't, we do.
constexpr auto INCOMING_CHANNEL_GRACE_PERIOD = 1s;

constexpr u16 PAGE_TIMEOUT_SLOTS = 4000;  // 4000 x 0.625 ms = 2.5 s

constexpr u8 PAGE_SCAN_TYPE_INTERLACED = 0x01;

// HCI error codes used as disconnect/reject reasons.
constexpr u8 HCI_REASON_REMOTE_USER_TERMINATED = 0x13;
constexpr u8 HCI_REASON_UNACCEPTABLE_BDADDR = 0x0f;
constexpr u8 HCI_PAGE_SCAN_REP_MODE_R1 = 0x01;
constexpr u16 ACL_PACKET_TYPES =
    HCI_PKT_DM1 | HCI_PKT_DH1 | HCI_PKT_DM3 | HCI_PKT_DH3 | HCI_PKT_DM5 | HCI_PKT_DH5;
// Pairing that hasn't finished after this long is given up; the remote is used unpaired.
constexpr auto AUTHENTICATION_TIMEOUT = 5s;
// An accepted incoming connection that never completes is forgotten after this long.
constexpr auto PENDING_CONNECTION_TIMEOUT = 10s;

// Inquiries alternate between the general and the limited inquiry access code.
constexpr std::array<u8, HCI_LAP_SIZE> LIAC{0x00, 0x8b, 0x9e};
constexpr std::array<u8, HCI_LAP_SIZE> GIAC{0x33, 0x8b, 0x9e};
constexpr u8 INQUIRY_LENGTH = 3;  // x 1.28 s

constexpr u8 MAJOR_DEVICE_CLASS_PERIPHERAL = 0x05;

u8 GetMajorDeviceClass(std::span<const u8, HCI_CLASS_SIZE> uclass)
{
  return uclass[1] & 0x1f;
}

std::string AddressToString(const bdaddr_t& address)
{
  bdaddr_t reversed;
  std::ranges::reverse_copy(address, reversed.begin());
  return Common::MacAddressToString(reversed);
}

using LinkKey = std::array<u8, HCI_KEY_SIZE>;
// Addresses are kept in HCI byte order (least significant byte first).
using LinkKeyMap = std::map<bdaddr_t, LinkKey>;

// Same format as Bluetooth Passthrough's link keys:
// "AA:BB:CC:DD:EE:FF=00112233445566778899aabbccddeeff,..."
LinkKeyMap ParseLinkKeys(const std::string& config_string)
{
  LinkKeyMap link_keys;
  for (std::string_view pair : SplitString(config_string, ','))
  {
    const auto index = pair.find('=');
    if (index == std::string_view::npos)
      continue;

    auto address = Common::StringToMacAddress(pair.substr(0, index));
    const auto key_string = pair.substr(index + 1);
    if (!address || key_string.size() != HCI_KEY_SIZE * 2)
    {
      WARN_LOG_FMT(WIIMOTE, "Skipping malformed Wii Remote link key entry.");
      continue;
    }
    std::ranges::reverse(*address);

    LinkKey key{};
    for (size_t i = 0; i < key.size(); ++i)
      TryParse(std::string(key_string.substr(i * 2, 2)), &key[i], 16);
    link_keys[*address] = key;
  }
  return link_keys;
}

std::string SerializeLinkKeys(const LinkKeyMap& link_keys)
{
  std::vector<std::string> entries;
  for (const auto& [address, key] : link_keys)
    entries.push_back(fmt::format("{}={:02x}", AddressToString(address), fmt::join(key, "")));
  return fmt::format("{}", fmt::join(entries, ","));
}

template <typename T>
std::optional<T> ReadStruct(std::span<const u8> data, size_t offset = 0)
{
  if (data.size() < offset + sizeof(T))
    return std::nullopt;
  T value;
  std::memcpy(&value, data.data() + offset, sizeof(T));
  return value;
}
}  // namespace

// Shared between the host thread and the WiimoteUSBBluetooth that owns the remote.
struct USBBluetoothLink
{
  explicit USBBluetoothLink(const bdaddr_t& address)
      : bdaddr{address}, id{"USB Bluetooth " + AddressToString(address)}
  {
  }

  void PushReport(std::span<const u8> report)
  {
    {
      std::lock_guard lk{mutex};
      // Dolphin's read thread polls continuously, so this only grows when nobody uses the remote.
      if (input_reports.size() >= 64)
        input_reports.pop_front();
      input_reports.emplace_back(report.begin(), report.end());
    }
    condition.notify_one();
  }

  void MarkDisconnected()
  {
    {
      std::lock_guard lk{mutex};
      connected = false;
    }
    condition.notify_all();
  }

  const bdaddr_t bdaddr;
  const std::string id;

  std::mutex mutex;
  std::condition_variable condition;
  std::deque<Report> input_reports;
  bool connected = true;
  bool wakeup = false;

  // Set once a WiimoteUSBBluetooth has been created for this link.
  std::atomic<bool> claimed = false;
};

class USBBluetoothHost
{
public:
  USBBluetoothHost();
  ~USBBluetoothHost();

  USBBluetoothHost(const USBBluetoothHost&) = delete;
  USBBluetoothHost& operator=(const USBBluetoothHost&) = delete;

  // Stops the host thread and disconnects all remotes. Idempotent.
  void Stop();

  // Thread safe.
  std::vector<std::shared_ptr<USBBluetoothLink>> GetReadyLinks();
  void RequestInquiry();
  void SendReport(const std::shared_ptr<USBBluetoothLink>& link, std::span<const u8> report);
  void Disconnect(const std::shared_ptr<USBBluetoothLink>& link);
  std::optional<std::string> TakeLinkKeysToSave();

private:
  struct Channel
  {
    u16 local_cid = 0;
    u16 remote_cid = 0;
    bool config_received = false;
    bool config_acknowledged = false;

    bool IsOpen() const { return remote_cid != 0 && config_received && config_acknowledged; }
  };

  struct Connection
  {
    u16 handle = 0;
    bdaddr_t bdaddr{};
    bool incoming = false;
    // An incoming connection we accepted that hasn't completed yet.
    bool pending = false;
    // Waiting for pairing to finish before opening the HID channels.
    bool authenticating = false;
    TimePoint connected_at{};
    // ACL packets sent on this connection that the controller hasn't completed yet.
    u16 outstanding_packets = 0;
    Channel control;
    Channel interrupt;
    std::shared_ptr<USBBluetoothLink> link;  // Set once both HID channels are open.
  };

  struct Request
  {
    std::shared_ptr<USBBluetoothLink> link;
    Report report;  // Empty for a disconnect request.
  };

  void ThreadFunc();

  bool OpenAdapter();
  void CloseAdapter();
  void ProcessRequests();
  void ScheduleRadio();
  void CheckConnections();
  u8 NextSignalIdent();

  template <u16 Opcode, typename CommandType>
  void SendCommand(const CommandType& command);
  void SendCommand(u16 opcode);

  void QueueACL(Connection& connection, u16 cid, std::span<const u8> payload);
  void FlushACL();
  void SendSignal(Connection& connection, u8 code, u8 ident, std::span<const u8> data);
  void OpenChannel(Connection& connection, Channel& channel, u16 psm);
  void SendConfigRequest(Connection& connection, const Channel& channel);

  void HandleEvent(std::span<const u8> event);
  void HandleInquiryResult(std::span<const u8> params, size_t response_size, size_t class_offset);
  void HandleConnectionComplete(std::span<const u8> params);
  void HandleConnectionRequest(std::span<const u8> params);
  void HandleAuthenticationComplete(std::span<const u8> params);
  void HandleDisconnectionComplete(std::span<const u8> params);
  void HandleCompletedPackets(std::span<const u8> params);
  void HandleLinkKeyRequest(std::span<const u8> params);
  void HandleLinkKeyNotification(std::span<const u8> params);
  void HandlePinCodeRequest(std::span<const u8> params);

  void HandleACL(std::span<const u8> packet);
  void HandleSignaling(Connection& connection, std::span<const u8> data);
  void CheckChannelsReady(Connection& connection);

  Connection* FindConnection(u16 handle);
  Connection* FindConnection(const bdaddr_t& address);
  Connection* FindConnection(const std::shared_ptr<USBBluetoothLink>& link);
  bool IsKnownRemote(const bdaddr_t& address) const;
  std::optional<LinkKey> FindLinkKey(const bdaddr_t& address) const;
  std::vector<bdaddr_t> GetKnownRemotes() const;

  std::thread m_thread;
  Common::Flag m_running{true};

  // Cross-thread state.
  std::mutex m_mutex;
  std::vector<std::shared_ptr<USBBluetoothLink>> m_ready_links;
  std::deque<Request> m_requests;
  std::optional<std::string> m_link_keys_to_save;
  std::atomic<bool> m_inquiry_requested = false;

  // Host thread state.
  std::unique_ptr<LibUSBBluetoothAdapter> m_adapter;
  TimePoint m_next_adapter_attempt{};
  bdaddr_t m_local_address{};
  u16 m_acl_credits = 0;
  std::deque<Report> m_acl_queue;
  std::vector<Connection> m_connections;
  LinkKeyMap m_link_keys;
  // Keys of remotes paired in Bluetooth Passthrough mode, which work with the same adapter.
  LinkKeyMap m_passthrough_link_keys;
  u8 m_signal_ident = 0;
  std::vector<bdaddr_t> m_discovered;
  size_t m_next_page_index = 0;
  bool m_paging = false;
  TimePoint m_paging_since{};
  TimePoint m_next_page{};
  bool m_inquiring = false;
  TimePoint m_inquiry_since{};
  TimePoint m_next_inquiry{};
  bool m_use_liac = true;
  bool m_logged_acl_drop = false;
};

USBBluetoothHost::USBBluetoothHost()
{
  m_link_keys = ParseLinkKeys(Config::Get(Config::MAIN_WIIMOTE_USB_BLUETOOTH_LINK_KEYS));
  m_passthrough_link_keys =
      ParseLinkKeys(Config::Get(Config::MAIN_BLUETOOTH_PASSTHROUGH_LINK_KEYS));
  m_thread = std::thread(&USBBluetoothHost::ThreadFunc, this);
}

USBBluetoothHost::~USBBluetoothHost()
{
  Stop();
}

void USBBluetoothHost::Stop()
{
  m_running.Clear();
  if (m_thread.joinable())
    m_thread.join();
}

std::vector<std::shared_ptr<USBBluetoothLink>> USBBluetoothHost::GetReadyLinks()
{
  std::lock_guard lk{m_mutex};
  return m_ready_links;
}

void USBBluetoothHost::RequestInquiry()
{
  m_inquiry_requested = true;
}

void USBBluetoothHost::SendReport(const std::shared_ptr<USBBluetoothLink>& link,
                                  std::span<const u8> report)
{
  std::lock_guard lk{m_mutex};
  m_requests.push_back({link, Report(report.begin(), report.end())});
}

void USBBluetoothHost::Disconnect(const std::shared_ptr<USBBluetoothLink>& link)
{
  std::lock_guard lk{m_mutex};
  m_requests.push_back({link, {}});
}

std::optional<std::string> USBBluetoothHost::TakeLinkKeysToSave()
{
  std::lock_guard lk{m_mutex};
  return std::exchange(m_link_keys_to_save, std::nullopt);
}

void USBBluetoothHost::ThreadFunc()
{
  Common::SetCurrentThreadName("Wii Remote USB Bluetooth Host");

  while (m_running.IsSet())
  {
    if (m_adapter && m_adapter->IsDeviceLost())
    {
      NOTICE_LOG_FMT(WIIMOTE, "USB Bluetooth adapter was removed.");
      CloseAdapter();
      m_next_adapter_attempt = Clock::now() + ADAPTER_RETRY_INTERVAL;
    }

    if (!m_adapter)
    {
      if (Clock::now() >= m_next_adapter_attempt && !OpenAdapter())
        m_next_adapter_attempt = Clock::now() + ADAPTER_RETRY_INTERVAL;
      std::this_thread::sleep_for(100ms);
      continue;
    }

    bool busy = false;
    while (true)
    {
      const auto event = m_adapter->ReceiveHCIEvent();
      if (event.empty())
        break;
      HandleEvent(event);
      busy = true;
    }
    while (true)
    {
      const auto packet = m_adapter->ReceiveACLData();
      if (packet.empty())
        break;
      HandleACL(packet);
      busy = true;
    }

    ProcessRequests();
    CheckConnections();
    FlushACL();
    ScheduleRadio();

    if (!busy)
      std::this_thread::sleep_for(1ms);
  }

  CloseAdapter();
}

bool USBBluetoothHost::OpenAdapter()
{
  auto adapter =
      std::make_unique<LibUSBBluetoothAdapter>(LibUSBBluetoothAdapter::OpenFailureMode::Silent);
  if (!adapter->IsOpen())
    return false;

  std::array<u8, 1> reset_status{};
  const hci_cmd_hdr_t reset{HCI_CMD_RESET, 0};
  if (!adapter->SendBlockingCommand(Common::AsU8Span(reset), reset_status) || reset_status[0] != 0)
  {
    ERROR_LOG_FMT(WIIMOTE, "USB Bluetooth adapter did not accept HCI reset.");
    return false;
  }

  hci_read_bdaddr_rp bdaddr_reply{};
  const hci_cmd_hdr_t read_bdaddr{HCI_CMD_READ_BDADDR, 0};
  if (!adapter->SendBlockingCommand(Common::AsU8Span(read_bdaddr),
                                    Common::AsWritableU8Span(bdaddr_reply)) ||
      bdaddr_reply.status != 0)
  {
    ERROR_LOG_FMT(WIIMOTE, "Could not read the address of the USB Bluetooth adapter.");
    return false;
  }

  hci_read_buffer_size_rp buffer_reply{};
  const hci_cmd_hdr_t read_buffer_size{HCI_CMD_READ_BUFFER_SIZE, 0};
  if (!adapter->SendBlockingCommand(Common::AsU8Span(read_buffer_size),
                                    Common::AsWritableU8Span(buffer_reply)) ||
      buffer_reply.status != 0 || buffer_reply.num_acl_pkts == 0)
  {
    ERROR_LOG_FMT(WIIMOTE, "Could not read the buffer size of the USB Bluetooth adapter.");
    return false;
  }

  m_adapter = std::move(adapter);
  m_local_address = bdaddr_reply.bdaddr;
  m_acl_credits = buffer_reply.num_acl_pkts;

  SendCommand<HCI_CMD_WRITE_PAGE_TIMEOUT>(hci_write_page_timeout_cp{PAGE_TIMEOUT_SLOTS});
  SendCommand<HCI_CMD_WRITE_PAGE_SCAN_TYPE>(hci_write_page_scan_type_cp{PAGE_SCAN_TYPE_INTERLACED});
  SendCommand<HCI_CMD_WRITE_SCAN_ENABLE>(hci_write_scan_enable_cp{HCI_PAGE_SCAN_ENABLE});

  NOTICE_LOG_FMT(WIIMOTE, "Using USB Bluetooth adapter {} for Wii Remotes ({} ACL buffers).",
                 AddressToString(m_local_address), m_acl_credits);
  return true;
}

void USBBluetoothHost::CloseAdapter()
{
  if (m_adapter && !m_adapter->IsDeviceLost())
  {
    for (auto& connection : m_connections)
    {
      SendCommand<HCI_CMD_DISCONNECT>(
          hci_discon_cp{connection.handle, HCI_REASON_REMOTE_USER_TERMINATED});
    }
  }

  for (auto& connection : m_connections)
  {
    if (connection.link)
      connection.link->MarkDisconnected();
  }
  m_connections.clear();
  m_acl_queue.clear();
  m_discovered.clear();
  m_paging = false;
  m_inquiring = false;

  {
    std::lock_guard lk{m_mutex};
    m_ready_links.clear();
    m_requests.clear();
  }

  // Waits for outstanding HCI commands, so the disconnects above are sent.
  m_adapter.reset();
}

void USBBluetoothHost::ProcessRequests()
{
  std::deque<Request> requests;
  {
    std::lock_guard lk{m_mutex};
    requests.swap(m_requests);
  }

  for (auto& request : requests)
  {
    Connection* const connection = FindConnection(request.link);
    if (!connection)
      continue;

    if (request.report.empty())
    {
      SendCommand<HCI_CMD_DISCONNECT>(
          hci_discon_cp{connection->handle, HCI_REASON_REMOTE_USER_TERMINATED});
      continue;
    }

    QueueACL(*connection, connection->interrupt.remote_cid, request.report);
  }
}

void USBBluetoothHost::CheckConnections()
{
  const auto now = Clock::now();

  std::erase_if(m_connections, [&](const Connection& connection) {
    return connection.pending && now - connection.connected_at > PENDING_CONNECTION_TIMEOUT;
  });

  for (auto& connection : m_connections)
  {
    if (connection.authenticating && now - connection.connected_at > AUTHENTICATION_TIMEOUT)
    {
      connection.authenticating = false;
      OpenChannel(connection, connection.control, L2CAP_PSM_HID_CNTL);
    }

    // A remote that reconnects on its own normally opens the HID channels. Some don't.
    if (!connection.pending && connection.incoming && connection.control.remote_cid == 0 &&
        now - connection.connected_at > INCOMING_CHANNEL_GRACE_PERIOD)
    {
      connection.incoming = false;
      OpenChannel(connection, connection.control, L2CAP_PSM_HID_CNTL);
    }
  }
}

u8 USBBluetoothHost::NextSignalIdent()
{
  // Identifier 0 is invalid.
  if (++m_signal_ident == 0)
    ++m_signal_ident;
  return m_signal_ident;
}

void USBBluetoothHost::ScheduleRadio()
{
  const auto now = Clock::now();

  if (m_paging && now - m_paging_since > PAGE_TIMEOUT_GUARD)
    m_paging = false;
  if (m_inquiring && now - m_inquiry_since > INQUIRY_TIMEOUT_GUARD)
    m_inquiring = false;
  if (m_paging || m_inquiring || m_connections.size() >= MAX_CONNECTIONS)
    return;

  const auto page = [&](const bdaddr_t& address) {
    DEBUG_LOG_FMT(WIIMOTE, "Paging {}", AddressToString(address));
    SendCommand<HCI_CMD_CREATE_CON>(
        hci_create_con_cp{address, ACL_PACKET_TYPES, HCI_PAGE_SCAN_REP_MODE_R1, 0, 0, 1});
    m_paging = true;
    m_paging_since = now;
  };

  // Remotes that answered an inquiry are in pairing mode right now: connect them first.
  if (!m_discovered.empty())
  {
    const bdaddr_t address = m_discovered.front();
    m_discovered.erase(m_discovered.begin());
    if (!FindConnection(address))
      page(address);
    return;
  }

  if (m_inquiry_requested.exchange(false) && now >= m_next_inquiry)
  {
    m_next_inquiry = now + INQUIRY_INTERVAL;
    // Give the inquiry time before the next page.
    m_next_page = now + INQUIRY_TIMEOUT_GUARD;

    hci_inquiry_cp inquiry{};
    std::ranges::copy(m_use_liac ? LIAC : GIAC, std::begin(inquiry.lap));
    inquiry.inquiry_length = INQUIRY_LENGTH;
    SendCommand<HCI_CMD_INQUIRY>(inquiry);
    m_use_liac = !m_use_liac;
    m_inquiring = true;
    m_inquiry_since = now;
    return;
  }

  // Page known remotes in turn. This connects them while SYNC or 1+2 is pressed, which also
  // covers remotes that don't answer inquiries (many third-party ones).
  if (now < m_next_page)
    return;
  m_next_page = now + PAGE_INTERVAL;

  const auto known_remotes = GetKnownRemotes();
  for (size_t tries = 0; tries < known_remotes.size(); ++tries)
  {
    const bdaddr_t& address = known_remotes[m_next_page_index++ % known_remotes.size()];
    if (!FindConnection(address))
    {
      page(address);
      return;
    }
  }
}

template <u16 Opcode, typename CommandType>
void USBBluetoothHost::SendCommand(const CommandType& command)
{
  HCICommandPayload<Opcode, CommandType> payload;
  payload.command = command;
  m_adapter->SendControlTransfer(Common::AsU8Span(payload));
}

void USBBluetoothHost::SendCommand(u16 opcode)
{
  const hci_cmd_hdr_t header{opcode, 0};
  m_adapter->SendControlTransfer(Common::AsU8Span(header));
}

void USBBluetoothHost::QueueACL(Connection& connection, u16 cid, std::span<const u8> payload)
{
  if (cid == 0)
    return;

  if (m_acl_queue.size() >= MAX_QUEUED_ACL_PACKETS)
  {
    if (!std::exchange(m_logged_acl_drop, true))
      WARN_LOG_FMT(WIIMOTE, "USB Bluetooth: outgoing queue full, dropping packets.");
    return;
  }
  m_logged_acl_drop = false;

  const hci_acldata_hdr_t acl_header{u16(HCI_MK_CON_HANDLE(connection.handle, HCI_PACKET_START, 0)),
                                     u16(sizeof(l2cap_hdr_t) + payload.size())};
  const l2cap_hdr_t l2cap_header{u16(payload.size()), cid};

  Report packet;
  packet.reserve(sizeof(acl_header) + sizeof(l2cap_header) + payload.size());
  const auto acl_bytes = Common::AsU8Span(acl_header);
  const auto l2cap_bytes = Common::AsU8Span(l2cap_header);
  packet.insert(packet.end(), acl_bytes.begin(), acl_bytes.end());
  packet.insert(packet.end(), l2cap_bytes.begin(), l2cap_bytes.end());
  packet.insert(packet.end(), payload.begin(), payload.end());
  m_acl_queue.push_back(std::move(packet));
}

void USBBluetoothHost::FlushACL()
{
  while (m_acl_credits > 0 && !m_acl_queue.empty())
  {
    const auto& packet = m_acl_queue.front();
    const u16 handle = HCI_CON_HANDLE(u16(packet[0] | (packet[1] << 8)));
    if (Connection* const connection = FindConnection(handle))
    {
      m_adapter->ScheduleBulkTransfer(ACL_DATA_OUT_ENDPOINT, packet, Clock::now());
      ++connection->outstanding_packets;
      --m_acl_credits;
    }
    m_acl_queue.pop_front();
  }
}

void USBBluetoothHost::SendSignal(Connection& connection, u8 code, u8 ident,
                                  std::span<const u8> data)
{
  const l2cap_cmd_hdr_t header{code, ident, u16(data.size())};
  std::vector<u8> payload;
  const auto header_bytes = Common::AsU8Span(header);
  payload.insert(payload.end(), header_bytes.begin(), header_bytes.end());
  payload.insert(payload.end(), data.begin(), data.end());
  QueueACL(connection, L2CAP_SIGNAL_CID, payload);
}

void USBBluetoothHost::OpenChannel(Connection& connection, Channel& channel, u16 psm)
{
  const l2cap_con_req_cp request{psm, channel.local_cid};
  SendSignal(connection, L2CAP_CONNECT_REQ, NextSignalIdent(), Common::AsU8Span(request));
}

void USBBluetoothHost::SendConfigRequest(Connection& connection, const Channel& channel)
{
  // No options: the default MTU is far larger than any Wii Remote report.
  const l2cap_cfg_req_cp request{channel.remote_cid, 0};
  SendSignal(connection, L2CAP_CONFIG_REQ, NextSignalIdent(), Common::AsU8Span(request));
}

void USBBluetoothHost::HandleEvent(std::span<const u8> event)
{
  if (event.size() < sizeof(hci_event_hdr_t))
    return;
  const auto params = event.subspan(sizeof(hci_event_hdr_t));

  switch (event[0])
  {
  case HCI_EVENT_INQUIRY_RESULT:
    HandleInquiryResult(params, sizeof(hci_inquiry_response),
                        offsetof(hci_inquiry_response, uclass));
    break;
  case HCI_EVENT_RSSI_RESULT:
    HandleInquiryResult(params, sizeof(hci_rssi_response), offsetof(hci_rssi_response, uclass));
    break;
  case HCI_EVENT_INQUIRY_COMPL:
    m_inquiring = false;
    break;
  case HCI_EVENT_CON_COMPL:
    HandleConnectionComplete(params);
    break;
  case HCI_EVENT_CON_REQ:
    HandleConnectionRequest(params);
    break;
  case HCI_EVENT_AUTH_COMPL:
    HandleAuthenticationComplete(params);
    break;
  case HCI_EVENT_DISCON_COMPL:
    HandleDisconnectionComplete(params);
    break;
  case HCI_EVENT_NUM_COMPL_PKTS:
    HandleCompletedPackets(params);
    break;
  case HCI_EVENT_PIN_CODE_REQ:
    HandlePinCodeRequest(params);
    break;
  case HCI_EVENT_LINK_KEY_REQ:
    HandleLinkKeyRequest(params);
    break;
  case HCI_EVENT_LINK_KEY_NOTIFICATION:
    HandleLinkKeyNotification(params);
    break;
  case HCI_EVENT_COMMAND_STATUS:
    if (const auto status = ReadStruct<hci_command_status_ep>(params); status && status->status)
    {
      if (status->opcode == HCI_CMD_CREATE_CON)
        m_paging = false;
      else if (status->opcode == HCI_CMD_INQUIRY)
        m_inquiring = false;
      DEBUG_LOG_FMT(WIIMOTE, "HCI command {:04x} failed with status {:02x}", status->opcode,
                    status->status);
    }
    break;
  default:
    break;
  }
}

void USBBluetoothHost::HandleInquiryResult(std::span<const u8> params, size_t response_size,
                                           size_t class_offset)
{
  if (params.empty())
    return;
  const size_t count = params[0];
  const auto responses = params.subspan(1);
  if (responses.size() < count * response_size)
    return;

  for (size_t i = 0; i < count; ++i)
  {
    const auto response = responses.subspan(i * response_size, response_size);
    const auto address = ReadStruct<bdaddr_t>(response);
    const auto uclass = response.subspan(class_offset).first<HCI_CLASS_SIZE>();
    if (!address || GetMajorDeviceClass(uclass) != MAJOR_DEVICE_CLASS_PERIPHERAL ||
        FindConnection(*address) || std::ranges::find(m_discovered, *address) != m_discovered.end())
    {
      continue;
    }

    NOTICE_LOG_FMT(WIIMOTE, "Found Wii Remote {} in pairing mode.", AddressToString(*address));
    m_discovered.push_back(*address);
  }
}

void USBBluetoothHost::HandleConnectionComplete(std::span<const u8> params)
{
  const auto complete = ReadStruct<hci_con_compl_ep>(params);
  if (!complete)
    return;

  // Incoming connections were accepted in HandleConnectionRequest; ours finish paging.
  Connection* const pending = FindConnection(complete->bdaddr);
  const bool incoming = pending != nullptr && pending->pending;
  if (!incoming)
    m_paging = false;

  if (complete->status != 0 || complete->link_type != HCI_LINK_ACL)
  {
    if (incoming)
      std::erase_if(m_connections, [&](const Connection& c) { return &c == pending; });
    return;
  }

  Connection& connection = incoming ? *pending : m_connections.emplace_back();
  connection.pending = false;
  connection.handle = HCI_CON_HANDLE(complete->con_handle);
  connection.bdaddr = complete->bdaddr;
  connection.incoming = incoming;
  connection.connected_at = Clock::now();
  connection.control.local_cid = CONTROL_CHANNEL_CID;
  connection.interrupt.local_cid = INTERRUPT_CHANNEL_CID;

  NOTICE_LOG_FMT(WIIMOTE, "Wii Remote {} connected over USB Bluetooth.",
                 AddressToString(connection.bdaddr));

  // A remote reconnecting on its own opens the HID channels itself.
  if (incoming)
    return;

  // A remote we connected to without a stored link key is in pairing mode. Pair it now, so it
  // can reconnect on a button press later. The HID channels are opened once that's done.
  if (!FindLinkKey(connection.bdaddr))
  {
    connection.authenticating = true;
    SendCommand<HCI_CMD_AUTH_REQ>(hci_auth_req_cp{connection.handle});
    return;
  }

  OpenChannel(connection, connection.control, L2CAP_PSM_HID_CNTL);
}

void USBBluetoothHost::HandleAuthenticationComplete(std::span<const u8> params)
{
  const auto complete = ReadStruct<hci_auth_compl_ep>(params);
  if (!complete)
    return;

  Connection* const connection = FindConnection(HCI_CON_HANDLE(complete->con_handle));
  if (!connection || !std::exchange(connection->authenticating, false))
    return;

  // Remotes in 1+2 mode expect a different PIN and fail here. They still work, just without
  // reconnecting on their own later.
  if (complete->status != 0)
  {
    INFO_LOG_FMT(WIIMOTE, "Wii Remote {} was not paired (status {:02x}).",
                 AddressToString(connection->bdaddr), complete->status);
  }

  OpenChannel(*connection, connection->control, L2CAP_PSM_HID_CNTL);
}

void USBBluetoothHost::HandleConnectionRequest(std::span<const u8> params)
{
  const auto request = ReadStruct<hci_con_req_ep>(params);
  if (!request)
    return;

  const bool acceptable = request->link_type == HCI_LINK_ACL &&
                          m_connections.size() < MAX_CONNECTIONS &&
                          !FindConnection(request->bdaddr) &&
                          (IsKnownRemote(request->bdaddr) ||
                           GetMajorDeviceClass(request->uclass) == MAJOR_DEVICE_CLASS_PERIPHERAL);

  if (!acceptable)
  {
    SendCommand<HCI_CMD_REJECT_CON>(
        hci_reject_con_cp{request->bdaddr, HCI_REASON_UNACCEPTABLE_BDADDR});
    return;
  }

  // Placeholder until the connection completes. 0xffff never matches a 12-bit ACL handle.
  Connection& connection = m_connections.emplace_back();
  connection.bdaddr = request->bdaddr;
  connection.handle = 0xffff;
  connection.incoming = true;
  connection.pending = true;
  connection.connected_at = Clock::now();

  SendCommand<HCI_CMD_ACCEPT_CON>(hci_accept_con_cp{request->bdaddr, HCI_ROLE_MASTER});
}

void USBBluetoothHost::HandleDisconnectionComplete(std::span<const u8> params)
{
  const auto complete = ReadStruct<hci_discon_compl_ep>(params);
  if (!complete || complete->status != 0)
    return;

  Connection* const connection = FindConnection(HCI_CON_HANDLE(complete->con_handle));
  if (!connection)
    return;

  NOTICE_LOG_FMT(WIIMOTE, "Wii Remote {} disconnected (reason {:02x}).",
                 AddressToString(connection->bdaddr), complete->reason);

  // The controller drops whatever it still had buffered for this connection.
  m_acl_credits += connection->outstanding_packets;

  if (connection->link)
  {
    connection->link->MarkDisconnected();
    std::lock_guard lk{m_mutex};
    std::erase(m_ready_links, connection->link);
  }

  std::erase_if(m_connections, [&](const Connection& c) { return &c == connection; });
}

void USBBluetoothHost::HandleCompletedPackets(std::span<const u8> params)
{
  if (params.empty())
    return;
  const size_t count = params[0];
  for (size_t i = 0; i < count; ++i)
  {
    const auto handle = ReadStruct<u16>(params, 1 + i * 4);
    const auto completed = ReadStruct<u16>(params, 3 + i * 4);
    if (!handle || !completed)
      return;

    m_acl_credits += *completed;
    if (Connection* const connection = FindConnection(HCI_CON_HANDLE(*handle)))
      connection->outstanding_packets -= std::min(connection->outstanding_packets, *completed);
  }
}

void USBBluetoothHost::HandlePinCodeRequest(std::span<const u8> params)
{
  const auto request = ReadStruct<hci_pin_code_req_ep>(params);
  if (!request)
    return;

  // Pairing with the SYNC button: like IOWin, use the host's address as the PIN.
  // The controller reports it in the byte order the PIN expects.
  NOTICE_LOG_FMT(WIIMOTE, "Pairing Wii Remote {}.", AddressToString(request->bdaddr));
  hci_pin_code_rep_cp reply{};
  reply.bdaddr = request->bdaddr;
  reply.pin_size = u8(m_local_address.size());
  std::ranges::copy(m_local_address, std::begin(reply.pin));
  SendCommand<HCI_CMD_PIN_CODE_REP>(reply);
}

void USBBluetoothHost::HandleLinkKeyRequest(std::span<const u8> params)
{
  const auto request = ReadStruct<hci_link_key_req_ep>(params);
  if (!request)
    return;

  if (const auto key = FindLinkKey(request->bdaddr))
  {
    hci_link_key_rep_cp reply{};
    reply.bdaddr = request->bdaddr;
    std::ranges::copy(*key, std::begin(reply.key));
    SendCommand<HCI_CMD_LINK_KEY_REP>(reply);
  }
  else
  {
    SendCommand<HCI_CMD_LINK_KEY_NEG_REP>(hci_link_key_neg_rep_cp{request->bdaddr});
  }
}

void USBBluetoothHost::HandleLinkKeyNotification(std::span<const u8> params)
{
  const auto notification = ReadStruct<hci_link_key_notification_ep>(params);
  if (!notification)
    return;

  std::ranges::copy(notification->key, std::begin(m_link_keys[notification->bdaddr]));
  NOTICE_LOG_FMT(WIIMOTE, "Paired Wii Remote {}. Pressing any button will reconnect it.",
                 AddressToString(notification->bdaddr));

  std::lock_guard lk{m_mutex};
  m_link_keys_to_save = SerializeLinkKeys(m_link_keys);
}

void USBBluetoothHost::HandleACL(std::span<const u8> packet)
{
  const auto acl_header = ReadStruct<hci_acldata_hdr_t>(packet);
  const auto l2cap_header = ReadStruct<l2cap_hdr_t>(packet, sizeof(hci_acldata_hdr_t));
  if (!acl_header || !l2cap_header)
    return;

  // Wii Remote packets are far smaller than any ACL buffer, so they are never fragmented.
  if (((acl_header->con_handle >> 12) & 3) != HCI_PACKET_START)
    return;

  Connection* const connection = FindConnection(HCI_CON_HANDLE(acl_header->con_handle));
  if (!connection)
    return;

  auto payload = packet.subspan(sizeof(hci_acldata_hdr_t) + sizeof(l2cap_hdr_t));
  payload = payload.first(std::min<size_t>(payload.size(), l2cap_header->length));

  if (l2cap_header->dcid == L2CAP_SIGNAL_CID)
  {
    HandleSignaling(*connection, payload);
  }
  else if (l2cap_header->dcid == connection->interrupt.local_cid && connection->link &&
           !payload.empty() && payload[0] == HID_DATA_INPUT && payload.size() <= MAX_PAYLOAD)
  {
    connection->link->PushReport(payload);
  }
}

void USBBluetoothHost::HandleSignaling(Connection& connection, std::span<const u8> data)
{
  while (const auto header = ReadStruct<l2cap_cmd_hdr_t>(data))
  {
    if (data.size() < sizeof(l2cap_cmd_hdr_t) + header->length)
      return;
    const auto command = data.subspan(sizeof(l2cap_cmd_hdr_t), header->length);
    data = data.subspan(sizeof(l2cap_cmd_hdr_t) + header->length);

    switch (header->code)
    {
    case L2CAP_CONNECT_REQ:
    {
      // The remote opens a channel to us (it reconnected on its own).
      const auto request = ReadStruct<l2cap_con_req_cp>(command);
      if (!request)
        break;
      Channel& channel =
          request->psm == L2CAP_PSM_HID_CNTL ? connection.control : connection.interrupt;
      channel.remote_cid = request->scid;
      const l2cap_con_rsp_cp response{channel.local_cid, request->scid, 0, 0};
      SendSignal(connection, L2CAP_CONNECT_RSP, header->ident, Common::AsU8Span(response));
      SendConfigRequest(connection, channel);
      break;
    }
    case L2CAP_CONNECT_RSP:
    {
      const auto response = ReadStruct<l2cap_con_rsp_cp>(command);
      if (!response || response->result == 1 /* pending */)
        break;
      if (response->result != 0)
      {
        WARN_LOG_FMT(WIIMOTE, "Wii Remote {} refused an L2CAP channel (result {}).",
                     AddressToString(connection.bdaddr), response->result);
        break;
      }
      Channel& channel = response->scid == connection.control.local_cid ? connection.control :
                                                                          connection.interrupt;
      channel.remote_cid = response->dcid;
      SendConfigRequest(connection, channel);
      break;
    }
    case L2CAP_CONFIG_REQ:
    {
      const auto request = ReadStruct<l2cap_cfg_req_cp>(command);
      if (!request)
        break;
      Channel& channel =
          request->dcid == connection.control.local_cid ? connection.control : connection.interrupt;
      const l2cap_cfg_rsp_cp response{channel.remote_cid, 0, 0};
      SendSignal(connection, L2CAP_CONFIG_RSP, header->ident, Common::AsU8Span(response));
      channel.config_received = true;
      CheckChannelsReady(connection);
      break;
    }
    case L2CAP_CONFIG_RSP:
    {
      const auto response = ReadStruct<l2cap_cfg_rsp_cp>(command);
      if (!response)
        break;
      const bool is_control = response->scid == connection.control.local_cid;
      (is_control ? connection.control : connection.interrupt).config_acknowledged = true;
      // We open the interrupt channel once the control channel is configured.
      if (is_control && !connection.incoming && connection.interrupt.remote_cid == 0)
        OpenChannel(connection, connection.interrupt, L2CAP_PSM_HID_INTR);
      CheckChannelsReady(connection);
      break;
    }
    case L2CAP_DISCONNECT_REQ:
      SendSignal(connection, L2CAP_DISCONNECT_RSP, header->ident, command);
      break;
    case L2CAP_ECHO_REQ:
      SendSignal(connection, L2CAP_ECHO_RSP, header->ident, command);
      break;
    case L2CAP_INFO_REQ:
      if (const auto request = ReadStruct<l2cap_info_req_cp>(command))
      {
        const l2cap_info_rsp_cp response{request->type, 1 /* not supported */};
        SendSignal(connection, L2CAP_INFO_RSP, header->ident, Common::AsU8Span(response));
      }
      break;
    default:
      break;
    }
  }
}

void USBBluetoothHost::CheckChannelsReady(Connection& connection)
{
  if (connection.link || !connection.control.IsOpen() || !connection.interrupt.IsOpen())
    return;

  connection.link = std::make_shared<USBBluetoothLink>(connection.bdaddr);
  INFO_LOG_FMT(WIIMOTE, "Wii Remote {} is ready.", AddressToString(connection.bdaddr));

  std::lock_guard lk{m_mutex};
  m_ready_links.push_back(connection.link);
}

auto USBBluetoothHost::FindConnection(u16 handle) -> Connection*
{
  const auto it = std::ranges::find(m_connections, handle, &Connection::handle);
  return it != m_connections.end() ? &*it : nullptr;
}

auto USBBluetoothHost::FindConnection(const bdaddr_t& address) -> Connection*
{
  const auto it = std::ranges::find(m_connections, address, &Connection::bdaddr);
  return it != m_connections.end() ? &*it : nullptr;
}

auto USBBluetoothHost::FindConnection(const std::shared_ptr<USBBluetoothLink>& link) -> Connection*
{
  const auto it = std::ranges::find(m_connections, link, &Connection::link);
  return it != m_connections.end() ? &*it : nullptr;
}

bool USBBluetoothHost::IsKnownRemote(const bdaddr_t& address) const
{
  return FindLinkKey(address).has_value();
}

std::optional<LinkKey> USBBluetoothHost::FindLinkKey(const bdaddr_t& address) const
{
  if (const auto it = m_link_keys.find(address); it != m_link_keys.end())
    return it->second;
  // Remotes paired in Bluetooth Passthrough mode with the same adapter reconnect as well.
  if (const auto it = m_passthrough_link_keys.find(address); it != m_passthrough_link_keys.end())
    return it->second;
  return std::nullopt;
}

std::vector<bdaddr_t> USBBluetoothHost::GetKnownRemotes() const
{
  std::vector<bdaddr_t> addresses;
  for (const auto& keys : {std::cref(m_link_keys), std::cref(m_passthrough_link_keys)})
  {
    for (const auto& address : keys.get() | std::views::keys)
    {
      if (std::ranges::find(addresses, address) == addresses.end())
        addresses.push_back(address);
    }
  }
  return addresses;
}

WiimoteUSBBluetooth::WiimoteUSBBluetooth(std::shared_ptr<USBBluetoothHost> host,
                                         std::shared_ptr<USBBluetoothLink> link)
    : m_host{std::move(host)}, m_link{std::move(link)}
{
}

WiimoteUSBBluetooth::~WiimoteUSBBluetooth()
{
  Shutdown();
}

std::string WiimoteUSBBluetooth::GetId() const
{
  return m_link->id;
}

bool WiimoteUSBBluetooth::ConnectInternal()
{
  return IsConnected();
}

void WiimoteUSBBluetooth::DisconnectInternal()
{
  m_host->Disconnect(m_link);
}

bool WiimoteUSBBluetooth::IsConnected() const
{
  std::lock_guard lk{m_link->mutex};
  return m_link->connected;
}

void WiimoteUSBBluetooth::IOWakeup()
{
  {
    std::lock_guard lk{m_link->mutex};
    m_link->wakeup = true;
  }
  m_link->condition.notify_all();
}

int WiimoteUSBBluetooth::IORead(u8* buf)
{
  std::unique_lock lk{m_link->mutex};
  m_link->condition.wait_for(lk, 200ms, [this] {
    return !m_link->input_reports.empty() || !m_link->connected || m_link->wakeup;
  });
  m_link->wakeup = false;

  if (!m_link->input_reports.empty())
  {
    const Report report = std::move(m_link->input_reports.front());
    m_link->input_reports.pop_front();
    std::ranges::copy(report, buf);
    buf[0] = WR_SET_REPORT | BT_INPUT;
    return int(report.size());
  }

  return m_link->connected ? -1 : 0;
}

int WiimoteUSBBluetooth::IOWrite(const u8* buf, size_t len)
{
  if (len == 0 || len > MAX_PAYLOAD || buf[0] != (WR_SET_REPORT | BT_OUTPUT) || !IsConnected())
    return 0;

  Report report(buf, buf + len);
  report[0] = HID_DATA_OUTPUT;
  m_host->SendReport(m_link, report);
  return int(len);
}

WiimoteScannerUSBBluetooth::WiimoteScannerUSBBluetooth() = default;

WiimoteScannerUSBBluetooth::~WiimoteScannerUSBBluetooth()
{
  if (!m_host)
    return;

  if (const auto link_keys = m_host->TakeLinkKeysToSave())
    Config::SetBase(Config::MAIN_WIIMOTE_USB_BLUETOOTH_LINK_KEYS, *link_keys);
  m_host->Stop();
}

void WiimoteScannerUSBBluetooth::Update()
{
  // Bluetooth Passthrough needs the adapter for itself.
  const bool enabled = Config::Get(Config::MAIN_WIIMOTE_USB_BLUETOOTH_ENABLED) &&
                       !Config::Get(Config::MAIN_BLUETOOTH_PASSTHROUGH_ENABLED);

  if (m_host)
  {
    if (const auto link_keys = m_host->TakeLinkKeysToSave())
      Config::SetBase(Config::MAIN_WIIMOTE_USB_BLUETOOTH_LINK_KEYS, *link_keys);
  }

  if (enabled && !m_host)
  {
    m_host = std::make_shared<USBBluetoothHost>();
  }
  else if (!enabled && m_host)
  {
    // Remotes still hold a reference to the host. Stopping disconnects them, which makes
    // Dolphin drop them and release it.
    m_host->Stop();
    m_host.reset();
  }
}

auto WiimoteScannerUSBBluetooth::FindNewWiimotes() -> FindResults
{
  if (m_host)
    m_host->RequestInquiry();
  return FindAttachedWiimotes();
}

auto WiimoteScannerUSBBluetooth::FindAttachedWiimotes() -> FindResults
{
  FindResults results;
  if (!m_host)
    return results;

  for (const auto& link : m_host->GetReadyLinks())
  {
    if (link->claimed || !IsNewWiimote(link->id))
      continue;
    link->claimed = true;

    auto wiimote = std::make_unique<WiimoteUSBBluetooth>(m_host, link);
    const bool is_balance_board = wiimote->IsBalanceBoard();
    NOTICE_LOG_FMT(WIIMOTE, "Found {} via USB Bluetooth: {}",
                   is_balance_board ? "balance board" : "Wii Remote", link->id);
    if (is_balance_board)
      results.balance_boards.emplace_back(std::move(wiimote));
    else
      results.wii_remotes.emplace_back(std::move(wiimote));
  }

  return results;
}
}  // namespace WiimoteReal

#endif
