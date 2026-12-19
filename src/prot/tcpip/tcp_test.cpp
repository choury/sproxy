// TCP 重传、SACK 清洗与拥塞控制单元测试（通过 SPROXY_FAKE_CLOCK 注入可控时钟，跨平台无符号劫持）
#include "prot/tcpip/tcp.h"
#include "misc/job.h"
#include "misc/buffer.h"
#include "misc/net.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>

#include <algorithm>
#include <memory>
#include <string>
#include <utility>
#include <vector>

static uint64_t g_fake_now_ms = 100000;

extern "C" uint64_t sproxy_fake_now_ms() {
    return g_fake_now_ms;
}

struct debug_flags_map debug[128] = {
    {"", false},
    {"EVENT", false},
    {"DNS", false},
    {"SSL", false},
    {"HTTP2", false},
    {"JOB", false},
    {"VPN", false},
    {"HPACK", false},
    {"HTTP", false},
    {"FILE", false},
    {"NET", false},
    {"QUIC", false},
    {"HTTP3", false},
    {"RWER", false},
    {"SOCKS", false},
    {"MESH", false},
    {nullptr, false},
};

void slog(int, const char*, ...) {}

extern "C" {
struct Addr;
const char* dumpAddr(const Addr*) { return ""; }
const char* storage_ntoa(const struct sockaddr_storage*) { return "127.0.0.1"; }
bool isLocalIp(const struct sockaddr_storage*) { return false; }
}

namespace {

constexpr uint16_t kMss = 1360;
constexpr uint16_t kClientPort = 40000;
constexpr uint16_t kServerPort = 443;
constexpr uint32_t kClientIsn = 50000;
constexpr uint16_t kInitWindow = 1000; // with wscale=9 => ~512KB

struct SentPkt {
    uint32_t seq = 0;
    size_t len = 0;
    uint8_t flags = 0;
};

struct TestConn {
    std::shared_ptr<TcpStatus> status;
    std::vector<SentPkt> sent;
    uint32_t peer_ack = 0;
    bool err_called = false;
    uint32_t err_code = 0;
    sockaddr_storage client{};
    sockaddr_storage server{};
    uint32_t data_received = 0;

    TestConn() = default;
    TestConn(const TestConn&) = delete;
    TestConn& operator=(const TestConn&) = delete;

    void clearSent() { sent.clear(); }

    void sendClientPkt(uint32_t seq, uint32_t ack, uint8_t flags,
                       uint16_t win = kInitWindow,
                       const std::vector<std::pair<uint32_t, uint32_t>>& sacks = {},
                       size_t payload_len = 0,
                       bool has_ts = false, uint32_t tsval = 0, uint32_t tsecr = 0) {
        auto pac = MakeIp(IPPROTO_TCP, &client, &server);
        pac->tcp->setseq(seq)->setack(ack)->setwindow(win)->setflag(flags);
        if (has_ts) {
            pac->tcp->settimestamp(tsval, tsecr);
        }
        std::vector<Sack> nodes(sacks.size());
        if (!sacks.empty()) {
            for (size_t i = 0; i < sacks.size(); i++) {
                nodes[i].left = htonl(sacks[i].first);
                nodes[i].right = htonl(sacks[i].second);
                nodes[i].next = (i + 1 < sacks.size()) ? &nodes[i + 1] : nullptr;
            }
            pac->tcp->setsack(&nodes[0]);
        }
        pac->tcp->padoptions();
        size_t hdrlen = pac->gethdrlen();
        std::string raw(hdrlen + payload_len, 'A');
        Buffer bb{raw.data(), raw.size()};
        status->PkgProc(pac, std::move(bb));
    }

    void serverSendGso(size_t len) {
        std::string data(len, 'D');
        SendData(status, Buffer{data.data(), data.size()});
    }

    void resetTimers() {
        status->ack_job.reset(nullptr);
        status->rto_job.reset(nullptr);
        status->retrans_job.reset(nullptr);
        status->pull_job.reset(nullptr);
        status->keepalive_job.reset(nullptr);
    }

    ~TestConn() {
        if (status) {
            resetTimers();
            status->PkgProc = nullptr;
            status->reqCB = nullptr;
            status->ackCB = nullptr;
            status->dataCB = nullptr;
            status->errCB = nullptr;
            status->sendCB = nullptr;
            status->sent_list.clear();
        }
    }
};

static sockaddr_storage make_ipv4(const char* ip, uint16_t port) {
    sockaddr_storage ss{};
    auto* sin = reinterpret_cast<sockaddr_in*>(&ss);
    sin->sin_family = AF_INET;
    sin->sin_port = htons(port);
    inet_pton(AF_INET, ip, &sin->sin_addr);
    return ss;
}

static std::unique_ptr<TestConn> make_established_conn(bool enable_sack, bool enable_gso = true,
                                                       uint32_t srtt_ms = 10, uint16_t syn_mss = kMss,
                                                       bool enable_ts = false) {
    auto conn = std::make_unique<TestConn>();
    TestConn* ptr = conn.get();
    ptr->client = make_ipv4("192.168.100.252", kClientPort);
    ptr->server = make_ipv4("10.0.0.1", kServerPort);
    ptr->status = std::make_shared<TcpStatus>();
    ptr->status->protocol = Protocol::TCP;
    if (enable_gso) {
        ptr->status->flags |= TUN_GSO_OFFLOAD;
    }
    ptr->status->reqCB = [ptr](std::shared_ptr<const Ip>) {
        SendSyn(ptr->status);
    };
    ptr->status->ackCB = [](std::shared_ptr<const Ip>) {};
    ptr->status->dataCB = [ptr](std::shared_ptr<const Ip>, Buffer&& bb) -> size_t {
        ptr->data_received += static_cast<uint32_t>(bb.len);
        return bb.len;
    };
    ptr->status->errCB = [ptr](std::shared_ptr<const Ip>, uint32_t code) {
        ptr->err_called = true;
        ptr->err_code = code;
    };
    ptr->status->sendCB = [ptr](std::shared_ptr<Ip> pac, Buffer&& bb, const GsoInfo&) {
        ptr->sent.push_back(SentPkt{pac->tcp->getseq(), bb.len, pac->tcp->getflag()});
    };

    auto syn = MakeIp(IPPROTO_TCP, &ptr->client, &ptr->server);
    syn->tcp->setseq(kClientIsn)->setwindow(65535)->setmss(syn_mss)->setwindowscale(9)->setflag(TH_SYN);
    if (enable_sack) {
        syn->tcp->setsack(nullptr);
    }
    if (enable_ts) {
        syn->tcp->settimestamp(1000, 0);
    }
    syn->tcp->padoptions();
    Buffer syn_bb(nullptr);
    SynProc(ptr->status, syn, std::move(syn_bb));

    ptr->peer_ack = ptr->status->sent_seq;
    ptr->sendClientPkt(kClientIsn + 1, ptr->peer_ack, TH_ACK, kInitWindow, {}, 0,
                       enable_ts, 1001, static_cast<uint32_t>(g_fake_now_ms));
    do_delayjob();

    ptr->status->srtt = srtt_ms;
    ptr->status->rttval = srtt_ms / 2;
    ptr->status->rto = std::max(srtt_ms + 4 * (srtt_ms / 2), RTO_MIN);
    ptr->status->cwnd = 100000;
    ptr->status->ssthresh = 100000;
    ptr->clearSent();
    return conn;
}

static int g_failures = 0;

static void check(bool ok, const char* what) {
    if (ok) {
        printf("PASS %s\n", what);
    } else {
        g_failures++;
        printf("FAIL %s\n", what);
    }
}

// 用例1：SACK Fast Retransmit 只重传空洞，绝不重传 sack_high 之后仍在途的尾部
static void test_sack_fast_retransmit_no_tail() {
    g_fake_now_ms = 100000;
    auto c = make_established_conn(true, true, 10);
    uint32_t base = c->status->sent_seq;

    c->serverSendGso(16000);
    c->clearSent();

    g_fake_now_ms += 10;
    for (int i = 0; i < 3; i++) {
        c->sendClientPkt(kClientIsn + 1, base, TH_ACK, kInitWindow, {{base + 1360, base + 2720}});
    }
    do_delayjob();

    check(c->status->in_fast_recovery, "case1: entered fast recovery");
    check(c->status->fast_retransmits == 1, "case1: fast_retransmits == 1");
    check(c->status->rto_timeouts == 0, "case1: rto_timeouts == 0");
    check(c->sent.size() == 1 && c->sent[0].seq == base && c->sent[0].len == 1360,
          "case1: only hole [base, base+1360) retransmitted, no tail");
    check(c->status->retransmits == 1, "case1: retransmits == 1");
    check(c->status->cwnd == c->status->ssthresh + 1360, "case1: cwnd = ssthresh + sacked_bytes");
}

// 用例2：同窗口多包丢失 + NewReno Partial ACK 保持 Fast Recovery、ssthresh 不重复减半、立即补发下一个空洞、Full ACK 退出
static void test_partial_ack_newreno() {
    g_fake_now_ms = 200000;
    auto c = make_established_conn(false, true, 10);
    uint32_t base = c->status->sent_seq;

    c->serverSendGso(16000);
    c->clearSent();

    g_fake_now_ms += 10;
    for (int i = 0; i < 3; i++) {
        c->sendClientPkt(kClientIsn + 1, base, TH_ACK, kInitWindow);
    }
    do_delayjob();

    uint32_t first_ssthresh = c->status->ssthresh;
    check(c->status->in_fast_recovery, "case2: entered fast recovery");
    check(first_ssthresh == 8000, "case2: ssthresh halved to in_flight/2 (8000)");
    check(c->sent.size() == 1 && c->sent[0].seq == base && c->sent[0].len == kMss,
          "case2: first lost segment retransmitted");

    c->clearSent();
    g_fake_now_ms += 2;
    c->sendClientPkt(kClientIsn + 1, base + kMss, TH_ACK, kInitWindow);
    do_delayjob();

    check(c->status->in_fast_recovery, "case2: stayed in fast recovery on partial ACK");
    check(c->status->ssthresh == first_ssthresh, "case2: ssthresh not halved again");
    check(c->sent.size() == 1 && c->sent[0].seq == base + kMss && c->sent[0].len == kMss,
          "case2: next missing segment retransmitted immediately on partial ACK");

    c->clearSent();
    g_fake_now_ms += 2;
    c->sendClientPkt(kClientIsn + 1, base + 16000, TH_ACK, kInitWindow);
    do_delayjob();

    check(!c->status->in_fast_recovery, "case2: exited fast recovery on full ACK");
    check(c->status->cwnd == first_ssthresh, "case2: cwnd restored to ssthresh on full ACK");
    check(c->sent.empty(), "case2: no extra retransmit on full ACK");
}

// 用例3：纯 DSACK 不触发 Fast Recovery、不膨胀 cwnd
static void test_pure_dsack_ignored() {
    g_fake_now_ms = 300000;
    auto c = make_established_conn(true, true, 10);
    uint32_t base = c->status->sent_seq;

    c->serverSendGso(16000);
    c->clearSent();
    uint32_t cwnd_before = c->status->cwnd;
    uint32_t ssthresh_before = c->status->ssthresh;

    g_fake_now_ms += 10;
    for (int i = 0; i < 6; i++) {
        c->sendClientPkt(kClientIsn + 1, base, TH_ACK, kInitWindow, {{base - 1360, base}});
    }
    do_delayjob();

    check(!c->status->in_fast_recovery, "case3: pure DSACK did not enter fast recovery");
    check(c->status->dupack == 0, "case3: pure DSACK did not increment dupack");
    check(c->status->cwnd == cwnd_before, "case3: pure DSACK did not inflate cwnd");
    check(c->status->ssthresh == ssthresh_before, "case3: pure DSACK did not halve ssthresh");
    check(c->sent.empty(), "case3: pure DSACK triggered no retransmit");
}

// 用例4：上传数据、纯窗口更新不触发 dupack；乱序迟到的旧 ACK（win=0）不覆写当前发送窗口
static void test_upload_winupdate_and_old_ack_window() {
    g_fake_now_ms = 400000;
    auto c = make_established_conn(false, true, 10);
    uint32_t base = c->status->sent_seq;

    c->serverSendGso(16000);
    c->clearSent();
    uint32_t ssthresh_before = c->status->ssthresh;

    g_fake_now_ms += 10;
    uint32_t cli_seq = kClientIsn + 1;
    for (int i = 0; i < 4; i++) {
        c->sendClientPkt(cli_seq, base, TH_ACK, kInitWindow, {}, 100);
        cli_seq += 100;
    }
    uint16_t latest_win = kInitWindow;
    for (int i = 0; i < 4; i++) {
        latest_win = static_cast<uint16_t>(kInitWindow + i + 1);
        c->sendClientPkt(cli_seq, base, TH_ACK, latest_win);
    }
    do_delayjob();

    check(!c->status->in_fast_recovery, "case4: upload/winupdate did not enter fast recovery");
    check(c->status->dupack == 0, "case4: dupack remained 0");
    check(c->status->ssthresh == ssthresh_before, "case4: ssthresh unchanged");
    check(c->status->window == latest_win, "case4: window updated to latest_win");

    // 推进 ack 后到达一个旧的乱序 ACK (ack < recv_ack, win = 0)，严禁把窗口清零
    c->sendClientPkt(cli_seq, base + kMss, TH_ACK, latest_win);
    c->sendClientPkt(cli_seq, base, TH_ACK, 0);
    check(c->status->window == latest_win, "case4: old ACK (ack < recv_ack) did not overwrite window");

    // 随后到达真实 DupACK，应正常被计为第 1 个 dupack（而非被误判为窗口更新）
    c->sendClientPkt(cli_seq, base + kMss, TH_ACK, latest_win);
    check(c->status->dupack == 1, "case4: subsequent real DupACK properly counted");
}

// 用例5：无 SACK 对端 Fast Retransmit 仅重传 1 个 MSS
static void test_nosack_fast_retransmit_single_mss() {
    g_fake_now_ms = 500000;
    auto c = make_established_conn(false, true, 10);
    uint32_t base = c->status->sent_seq;

    c->serverSendGso(16000);
    c->clearSent();

    g_fake_now_ms += 10;
    for (int i = 0; i < 3; i++) {
        c->sendClientPkt(kClientIsn + 1, base, TH_ACK, kInitWindow);
    }
    do_delayjob();

    check(c->status->in_fast_recovery, "case5: entered fast recovery");
    check(c->sent.size() == 1 && c->sent[0].seq == base && c->sent[0].len == kMss,
          "case5: only 1 MSS retransmitted without SACK");
    check(c->status->cwnd == c->status->ssthresh + 3 * kMss, "case5: cwnd = ssthresh + 3*MSS");
}

// 用例6：重复 SYN 仅重发 SYN+ACK，不触发 RTO 超时、不砍 cwnd
static void test_dup_syn_no_rto() {
    g_fake_now_ms = 600000;
    auto conn = std::make_unique<TestConn>();
    TestConn* ptr = conn.get();
    ptr->client = make_ipv4("192.168.100.252", kClientPort);
    ptr->server = make_ipv4("10.0.0.1", kServerPort);
    ptr->status = std::make_shared<TcpStatus>();
    ptr->status->protocol = Protocol::TCP;
    ptr->status->flags |= TUN_GSO_OFFLOAD;
    ptr->status->reqCB = [ptr](std::shared_ptr<const Ip>) {
        SendSyn(ptr->status);
    };
    ptr->status->ackCB = [](std::shared_ptr<const Ip>) {};
    ptr->status->dataCB = [](std::shared_ptr<const Ip>, Buffer&& bb) -> size_t { return bb.len; };
    ptr->status->errCB = [ptr](std::shared_ptr<const Ip>, uint32_t code) {
        ptr->err_called = true;
        ptr->err_code = code;
    };
    ptr->status->sendCB = [ptr](std::shared_ptr<Ip> pac, Buffer&& bb, const GsoInfo&) {
        ptr->sent.push_back(SentPkt{pac->tcp->getseq(), bb.len, pac->tcp->getflag()});
    };

    auto syn = MakeIp(IPPROTO_TCP, &ptr->client, &ptr->server);
    syn->tcp->setseq(kClientIsn)->setwindow(65535)->setmss(kMss)->setwindowscale(9)->setflag(TH_SYN)->padoptions();
    Buffer syn_bb(nullptr);
    SynProc(ptr->status, syn, std::move(syn_bb));

    uint32_t cwnd_before = ptr->status->cwnd;
    uint32_t ssthresh_before = ptr->status->ssthresh;
    ptr->clearSent();

    g_fake_now_ms += 50;
    ptr->sendClientPkt(kClientIsn, 0, TH_SYN, 65535);
    do_delayjob();

    check(ptr->sent.size() == 1 && (ptr->sent[0].flags & (TH_SYN | TH_ACK)) == (TH_SYN | TH_ACK)
          && ptr->sent[0].len == 0,
          "case6: dup SYN resent SYN+ACK only");
    check(ptr->status->rto_timeouts == 0, "case6: dup SYN did not increment rto_timeouts");
    check(ptr->status->rto_factor == 1, "case6: dup SYN did not increment rto_factor");
    check(ptr->status->cwnd == cwnd_before, "case6: dup SYN did not cut cwnd");
    check(ptr->status->ssthresh == ssthresh_before, "case6: dup SYN did not cut ssthresh");
}

// 用例7：RTO 超时遵循 RFC 5681 仅首传 1 MSS（不连带轰炸后续块），随后按 ACK + SACK 经 LossClock 慢启动补齐
static void test_rto_single_mss_and_loss_clock() {
    g_fake_now_ms = 700000;
    auto c = make_established_conn(true, true, 10);
    uint32_t base = c->status->sent_seq;
    c->serverSendGso(16000);
    g_fake_now_ms += 50;
    c->serverSendGso(4000);
    c->clearSent();

    // 首次 RTO (200ms) 到期：必须仅重传最早未确认的 1 个 MSS，不轰炸整块 16000B 或第二块 4000B
    g_fake_now_ms += 200;
    do_delayjob();

    check(c->status->rto_timeouts == 1, "case7: RTO incremented rto_timeouts");
    check(c->status->rto_factor == 2, "case7: RTO incremented rto_factor");
    check(c->status->cwnd == kMss, "case7: RTO reset cwnd to 1 MSS");
    check(c->status->ssthresh == 10000, "case7: RTO set ssthresh = in_flight/2 (10000)");
    check(c->sent.size() == 1 && c->sent[0].seq == base && c->sent[0].len == kMss,
          "case7: RTO only sent 1 MSS [base, base+1360)");

    // 对端确认首段后 cwnd 慢启动增至 2*MSS，不盲目重发整块
    c->clearSent();
    g_fake_now_ms += 10;
    c->sendClientPkt(kClientIsn + 1, base + kMss, TH_ACK, kInitWindow);
    do_delayjob();

    check(c->status->cwnd == 2 * kMss && c->sent.empty(),
          "case7: post-RTO ACK slow-started cwnd to 2*MSS without flooding");
}

// 用例8：同毫秒递增 SACK 不重复重传首洞 + 第二空洞达 DupThresh 立即补发 + Partial ACK 在 RTT 抖动下不误重传、二次丢失由 RTO 兜底
static void test_same_ms_dedup_and_retrans_second_loss() {
    g_fake_now_ms = 800000;
    auto c = make_established_conn(true, true, 20);
    uint32_t base = c->status->sent_seq;

    c->serverSendGso(16000);
    c->clearSent();

    // 不推进时钟（模拟亚毫秒 LAN：now == first_sent）触发首次 Fast Retransmit 补发 [base, base+1360)
    for (int i = 0; i < 3; i++) {
        c->sendClientPkt(kClientIsn + 1, base, TH_ACK, kInitWindow, {{base + kMss, base + 2 * kMss}});
    }
    do_delayjob();
    check(c->sent.size() == 1 && c->sent[0].seq == base && c->sent[0].len == kMss,
          "case8a: first hole sent at t+0ms");

    // 同一毫秒内到达新 SACK（上方累计 SACK 达 3*MSS = 4080B），暴露第二空洞 [base+2720, base+4080)：首洞不得重发！
    c->clearSent();
    c->sendClientPkt(kClientIsn + 1, base, TH_ACK, kInitWindow,
                     {{base + kMss, base + 2 * kMss}, {base + 3 * kMss, base + 6 * kMss}});
    do_delayjob();
    check(c->sent.size() == 1 && c->sent[0].seq == base + 2 * kMss && c->sent[0].len == kMss,
          "case8b: same-ms expanding SACK sent only second hole without duplicating first hole");

    // 构造一次重传包含 2*MSS [0, 2720)：
    // 1) 收到首段正常填洞 Partial ACK 时，在途第 2 段受 resent_ranges 保护不得重发（避免 O(N^2) 风暴）
    // 2) 即使 RTT 抖动超过 1*srtt (t+30ms > 20ms)，仍按 RFC 6675 不盲目二次重发；满 RTO (200ms) 后由 RTO 兜底重传
    g_fake_now_ms = 810000;
    auto c2 = make_established_conn(true, true, 20);
    uint32_t b2 = c2->status->sent_seq;
    c2->serverSendGso(16000);
    c2->clearSent();

    g_fake_now_ms += 20;
    for (int i = 0; i < 3; i++) {
        c2->sendClientPkt(kClientIsn + 1, b2, TH_ACK, kInitWindow, {{b2 + 2 * kMss, b2 + 6 * kMss}});
    }
    do_delayjob();
    check(c2->sent.size() == 1 && c2->sent[0].seq == b2 && c2->sent[0].len == 2 * kMss,
          "case8c: 2*MSS hole retransmitted in one batch");

    c2->clearSent();
    g_fake_now_ms += 15;
    c2->sendClientPkt(kClientIsn + 1, b2 + kMss, TH_ACK, kInitWindow, {{b2 + 2 * kMss, b2 + 16000}});
    do_delayjob();
    check(c2->sent.empty(),
          "case8d: immediate Partial ACK within srtt did not re-retransmit in-flight second segment");

    g_fake_now_ms += 15; // 累计 +30ms (> srtt 20ms 正常抖动)，不得盲目二次重发
    do_delayjob();
    check(c2->sent.empty(),
          "case8e: normal RTT jitter (> 1*srtt) did not trigger spurious re-retransmission");

    g_fake_now_ms += 185; // 距 Partial ACK 满 RTO_MIN (200ms)，RTO 兜底重传二次丢失段
    do_delayjob();
    check(c2->status->rto_timeouts == 1 && !c2->status->in_fast_recovery
          && c2->sent.size() == 1 && c2->sent[0].seq == b2 + kMss && c2->sent[0].len == kMss,
          "case8f: second-lost segment cleanly recovered by RTO fallback");
}

// 用例9：跨 ack 边界 SACK 块裁剪、跨半圆回绕畸形块、退化/超前未发送 SACK 剔除（单包 <= 4 个 SACK 块符合 TCP 头部 60B 限制）
static void test_sack_sanitization_edge_cases() {
    // 9a: 跨 ack 边界块 + 距 base ~2^31 非法块 + 超过 sent_seq 非法块 + 有效块（共 4 个块）
    g_fake_now_ms = 900000;
    auto c = make_established_conn(true, true, 10);
    uint32_t base = c->status->sent_seq;
    c->serverSendGso(16000);
    c->clearSent();

    g_fake_now_ms += 10;
    for (int i = 0; i < 3; i++) {
        c->sendClientPkt(kClientIsn + 1, base, TH_ACK, kInitWindow,
                         {{base - 500, base + kMss},
                          {base + 0x80000500u, base + 0x80000600u},
                          {base + 16000, base + 17000},
                          {base + 2 * kMss, base + 5 * kMss}});
    }
    do_delayjob();

    check(c->status->in_fast_recovery, "case9a: straddling + bogus SACKs still entered fast recovery");
    check(c->sent.size() == 1 && c->sent[0].seq == base + kMss && c->sent[0].len == kMss,
          "case9a: straddling SACK trimmed and bogus ~2^31 SACK stripped without corrupting order");

    // 9b: 跨半圆畸形块 [base + 0x10000, base + 0x80005000)（after(right,left) 且 !after(right,sent_seq)）及退化块
    g_fake_now_ms = 910000;
    auto c2 = make_established_conn(true, true, 10);
    uint32_t b2 = c2->status->sent_seq;
    c2->serverSendGso(16000);
    c2->clearSent();

    g_fake_now_ms += 10;
    for (int i = 0; i < 3; i++) {
        c2->sendClientPkt(kClientIsn + 1, b2, TH_ACK, kInitWindow,
                          {{b2 + 0x00010000u, b2 + 0x80005000u},
                           {b2 + 500, b2 + 500},
                           {b2 + kMss, b2 + 3 * kMss}});
    }
    do_delayjob();

    check(c2->status->in_fast_recovery, "case9b: cross-semicircle bogus SACK did not block fast recovery");
    check(c2->status->cwnd == c2->status->ssthresh + 2 * kMss,
          "case9b: cross-semicircle bogus SACK stripped without 2GiB cwnd explosion");
    check(c2->sent.size() == 1 && c2->sent[0].seq == b2 && c2->sent[0].len == kMss,
          "case9b: hole [b2, b2+1360) properly retransmitted");
}

// 用例10：32 位序列号回绕 (0xFFFFFF00 -> 0x00003000) 与 32 位时间戳回绕下的 SACK 快重传
static void test_seq_and_time_wraparound() {
    g_fake_now_ms = 0xFFFFFFF0ull;
    auto c = make_established_conn(true, true, 10);
    // 将连接当前发送序号移到回绕边界前 2000 字节
    uint32_t wrap_base = 0xFFFFF830u; // 0xFFFFFFFF - 1999
    c->status->sent_seq = wrap_base;
    c->status->recv_ack = wrap_base;

    c->serverSendGso(8160); // 6 * MSS，跨越 0x00000000
    c->clearSent();

    g_fake_now_ms += 32; // 时间戳同样跨越 32 位 0xFFFFFFFF 回绕
    for (int i = 0; i < 3; i++) {
        c->sendClientPkt(kClientIsn + 1, wrap_base, TH_ACK, kInitWindow,
                         {{wrap_base + kMss, wrap_base + 4 * kMss}});
    }
    do_delayjob();

    check(c->status->in_fast_recovery, "case10: entered fast recovery across 32-bit seq & time wrap");
    check(c->sent.size() == 1 && c->sent[0].seq == wrap_base && c->sent[0].len == kMss,
          "case10: exact hole retransmitted across 32-bit wrap");

    c->clearSent();
    g_fake_now_ms += 10;
    c->sendClientPkt(kClientIsn + 1, wrap_base + 8160, TH_ACK, kInitWindow);
    do_delayjob();
    check(!c->status->in_fast_recovery && c->status->sent_list.empty(),
          "case10: full ACK across wrap cleaned sent_list and exited recovery");
}

// 用例11：已 SACK 的乱序 FIN 不被重复重传；LAST_ACK 中间 ACK 正常推进；RST 彻底取消重传定时器
static void test_fin_sack_closeproc_and_rst_cleanup() {
    // 11a: 数据 + FIN，其中 FIN 已被 SACK，前序数据丢失
    g_fake_now_ms = 1100000;
    auto c = make_established_conn(true, true, 10);
    // 对端先发 FIN 让本端进入 CLOSE_WAIT，随后本端发数据 + FIN 进入 LAST_ACK (CloseProc)
    c->sendClientPkt(kClientIsn + 1, c->status->sent_seq, TH_ACK | TH_FIN, kInitWindow);
    do_delayjob();
    check(c->status->state == TCP_CLOSE_WAIT, "case11a: entered CLOSE_WAIT");

    uint32_t base = c->status->sent_seq;
    c->serverSendGso(2 * kMss);
    SendData(c->status, Buffer(nullptr)); // 发送 FIN (占用 base + 2*kMss, 长度 1)
    check(c->status->state == TCP_LAST_ACK, "case11a: entered LAST_ACK");
    c->clearSent();

    // 在 LAST_ACK (CloseProc) 下收到带 SACK 覆盖第二段与 FIN [base+kMss, base+2*kMss+1) 的 3 个 DupACK
    g_fake_now_ms += 10;
    for (int i = 0; i < 3; i++) {
        c->sendClientPkt(kClientIsn + 2, base, TH_ACK, kInitWindow, {{base + kMss, base + 2 * kMss + 1}});
    }
    do_delayjob();

    check(c->sent.size() == 1 && c->sent[0].seq == base && c->sent[0].len == kMss
          && (c->sent[0].flags & TH_FIN) == 0,
          "case11a: LAST_ACK retransmitted only missing data, SACKed FIN not resent");

    // 对端确认全部数据与 FIN，进入 TCP_CLOSE
    c->sendClientPkt(kClientIsn + 2, base + 2 * kMss + 1, TH_ACK, kInitWindow);
    check(c->status->state == TCP_CLOSE && c->err_called && c->err_code == NOERROR,
          "case11a: LAST_ACK closed cleanly on final ACK");

    // 11b: 收到 RST 后推进时钟，不再触发任何僵尸重传
    g_fake_now_ms = 1200000;
    auto c2 = make_established_conn(true, true, 10);
    c2->serverSendGso(8000);
    c2->clearSent();
    c2->sendClientPkt(kClientIsn + 1, c2->status->recv_ack, TH_RST, 0);
    g_fake_now_ms += 5000;
    do_delayjob();
    check(c2->status->state == TCP_CLOSE && c2->sent.empty() && c2->status->rto_timeouts == 0,
          "case11b: RST cleared timers and prevented zombie retransmits");
}

// 用例12：KeepAlive 探测正常确认不死循环；多包丢失逐包填洞无 O(N^2) 风暴；无 Timestamp 下 RTT > 200ms 正常向上收敛；未变化 SACK 窗口更新不误触发快重传
static void test_keepalive_multihole_storm_and_rtt_convergence() {
    // 12a: KeepAlive 探测发出后收到对端 ack == recv_ack 保活回复，必须清除保活状态并停止 RTO
    g_fake_now_ms = 1300000;
    auto c1 = make_established_conn(true, true, 10);
    g_fake_now_ms += 60000;
    do_delayjob(); // 触发 KeepAlive
    check((c1->status->flags & TCP_KEEPALIVING) != 0 && c1->sent.size() == 1
          && c1->sent[0].seq == c1->status->sent_seq - 1 && c1->sent[0].len == 0,
          "case12a: KeepAlive probe sent after 60s idle");

    c1->clearSent();
    g_fake_now_ms += 10;
    c1->sendClientPkt(kClientIsn + 1, c1->status->sent_seq, TH_ACK, kInitWindow);
    do_delayjob();
    check((c1->status->flags & TCP_KEEPALIVING) == 0 && c1->status->sent_list.empty(),
          "case12a: KeepAlive ACK cleared TCP_KEEPALIVING and popped probe");

    // 再推进 50s（< 下一次 60s keepalive），不得触发任何 RTO 重传或 RST
    g_fake_now_ms += 50000;
    do_delayjob();
    check(c1->status->state == TCP_ESTABLISHED && !c1->err_called
          && c1->status->rto_timeouts == 0 && c1->sent.empty(),
          "case12a: connection stayed healthy without RTO loop or RST");

    // 12b: 连续 6*MSS 突发丢包后对端逐包回填洞 Immediate Partial ACK，总重传字节严格等于 6*MSS（无 O(N^2) 风暴）
    g_fake_now_ms = 1400000;
    auto c2 = make_established_conn(true, true, 20);
    uint32_t b2 = c2->status->sent_seq;
    c2->serverSendGso(10 * kMss);
    c2->clearSent();

    g_fake_now_ms += 20;
    for (int i = 0; i < 3; i++) {
        c2->sendClientPkt(kClientIsn + 1, b2, TH_ACK, kInitWindow, {{b2 + 6 * kMss, b2 + 10 * kMss}});
    }
    do_delayjob();
    check(c2->sent.size() == 1 && c2->sent[0].seq == b2 && c2->sent[0].len == 5 * kMss,
          "case12b: initial retransmit bounded by ssthresh (5*MSS of 6*MSS hole)");

    c2->clearSent();
    for (int i = 1; i <= 5; i++) {
        g_fake_now_ms += 1; // 逐包填洞 Immediate ACK 在 < srtt (20ms) 内连续到达
        c2->sendClientPkt(kClientIsn + 1, b2 + i * kMss, TH_ACK, kInitWindow,
                          {{b2 + 6 * kMss, b2 + 10 * kMss}});
        do_delayjob();
    }
    c2->sendClientPkt(kClientIsn + 1, b2 + 10 * kMss, TH_ACK, kInitWindow);
    do_delayjob();
    check(c2->sent.size() == 1 && c2->sent[0].seq == b2 + 5 * kMss && c2->sent[0].len == kMss
          && !c2->status->in_fast_recovery,
          "case12b: only remaining 1*MSS clocked out across 5 immediate Partial ACKs (total 6*MSS, zero duplicates)");

    // 12c: 无 Timestamp 时路径真实 RTT 从 20ms 升至 300ms (> RTO_MIN 200ms) 能平滑向上收敛
    g_fake_now_ms = 1500000;
    auto c3 = make_established_conn(false, true, 20);
    for (int round = 0; round < 10; round++) {
        uint32_t s = c3->status->sent_seq;
        c3->serverSendGso(kMss);
        // 用中途额外发新包保持 rto_job 刷新，模拟长流水线中 300ms RTT 未超时的真实样本
        g_fake_now_ms += 150;
        c3->serverSendGso(kMss);
        g_fake_now_ms += 150;
        c3->sendClientPkt(kClientIsn + 1, s + kMss, TH_ACK, kInitWindow);
        g_fake_now_ms += 150;
        c3->sendClientPkt(kClientIsn + 1, s + 2 * kMss, TH_ACK, kInitWindow);
    }
    check(c3->status->srtt > 150 && c3->status->rto > 300,
          "case12c: non-timestamp SRTT and RTO converged upward past 200ms floor");

    // 12d: 携带未变化旧 SACK 块的纯窗口更新包不应累加 dupack 误入 Fast Recovery
    g_fake_now_ms = 1600000;
    auto c4 = make_established_conn(true, true, 10);
    uint32_t b4 = c4->status->sent_seq;
    c4->serverSendGso(6 * kMss);
    c4->clearSent();

    g_fake_now_ms += 10;
    // 第 1 个真实乱序 DupACK
    c4->sendClientPkt(kClientIsn + 1, b4, TH_ACK, kInitWindow, {{b4 + kMss, b4 + 2 * kMss}});
    check(c4->status->dupack == 1, "case12d: first SACK DupACK counted");

    // 随后对端应用层连续 read() 触发 4 个窗口递增、附带完全相同 SACK 块的 Window Update
    for (int i = 1; i <= 4; i++) {
        c4->sendClientPkt(kClientIsn + 1, b4, TH_ACK, static_cast<uint16_t>(kInitWindow + i * 10),
                          {{b4 + kMss, b4 + 2 * kMss}});
    }
    do_delayjob();
    check(!c4->status->in_fast_recovery && c4->status->dupack == 1 && c4->sent.empty(),
          "case12d: window updates with unchanged SACK did not trigger spurious fast recovery");
}

// 用例13：Timestamp + 60s KeepAlive 不污染 SRTT/RTO；保活期间并发 SendAck + SendData 不阻塞重传；MSS=0 钳制与非 GSO 切片
static void test_round3_regressions() {
    // 13a: 启用 TCP Timestamp 时，对端对窗口外 KeepAlive 探测回显 60s 前旧 TSecr（RFC 7323 §4.3），不得污染 SRTT/RTO
    g_fake_now_ms = 1700000;
    auto c1 = make_established_conn(true, true, 10, kMss, true);
    uint32_t old_ts = static_cast<uint32_t>(g_fake_now_ms);
    uint32_t b1 = c1->status->sent_seq;
    c1->serverSendGso(kMss);
    g_fake_now_ms += 10;
    c1->sendClientPkt(kClientIsn + 1, b1 + kMss, TH_ACK, kInitWindow, {}, 0, true, 2000, old_ts);
    do_delayjob();
    check(c1->status->ts_enable == 1 && c1->status->srtt == 10 && c1->status->rto == RTO_MIN,
          "case13a: timestamp baseline srtt=10ms rto=200ms");

    g_fake_now_ms += 60000;
    do_delayjob(); // 发出 KeepAlive 探测
    check((c1->status->flags & TCP_KEEPALIVING) != 0, "case13a: KeepAlive probe active");

    g_fake_now_ms += 10;
    // 对端因窗口外 seq = RCV.NXT - 1 未更新 TS.Recent，回显 60020ms 前的 old_ts
    c1->sendClientPkt(kClientIsn + 1, b1 + kMss, TH_ACK, kInitWindow, {}, 0, true, 62010, old_ts);
    do_delayjob();
    check((c1->status->flags & TCP_KEEPALIVING) == 0 && c1->status->srtt == 10 && c1->status->rto == RTO_MIN,
          "case13a: stale TSecr on KeepAlive ACK did not pollute srtt/rto");

    // 13b: TCP_KEEPALIVING 期间并发收到对端保活包触发 SendAck，紧接着 SendData 发送的新数据丢包时必须能正常重传
    g_fake_now_ms = 1800000;
    auto c2 = make_established_conn(true, true, 10, kMss, true);
    g_fake_now_ms += 60000;
    do_delayjob(); // 进入 TCP_KEEPALIVING
    check((c2->status->flags & TCP_KEEPALIVING) != 0, "case13b: entered TCP_KEEPALIVING");

    // 收到对端 keep-alive 报文 (seq = want_seq - 1)，触发 SendAck
    c2->sendClientPkt(kClientIsn, c2->status->sent_seq, TH_ACK, kInitWindow, {}, 0, true, 3000,
                      static_cast<uint32_t>(g_fake_now_ms));
    do_delayjob();
    check(c2->status->sent_list.size() == 1, "case13b: SendAck did not push 0-byte ACK into sent_list");

    uint32_t b2 = c2->status->sent_seq;
    c2->serverSendGso(2 * kMss);
    c2->clearSent();
    check((c2->status->flags & TCP_KEEPALIVING) == 0 && c2->status->sent_list.size() == 1,
          "case13b: SendData stripped keepalive probe cleanly");

    g_fake_now_ms += 10;
    for (int i = 0; i < 3; i++) {
        c2->sendClientPkt(kClientIsn + 1, b2, TH_ACK, kInitWindow, {{b2 + kMss, b2 + 2 * kMss}}, 0,
                          true, 3010 + i, static_cast<uint32_t>(g_fake_now_ms - 10));
    }
    do_delayjob();
    check(c2->sent.size() == 1 && c2->sent[0].seq == b2 && c2->sent[0].len == kMss,
          "case13b: lost data segment after KeepAlive+SendAck retransmitted cleanly");

    // 13c: SYN 携带 MSS=0 且关闭 GSO 时，mss 钳制为 TCP_MIN_MSS (64)，Cap > 0，发送与重传均按 64B 切片
    g_fake_now_ms = 1900000;
    auto c3 = make_established_conn(true, false, 10, 0, false);
    check(c3->status->mss == TCP_MIN_MSS && Cap(c3->status) > 0,
          "case13c: SYN MSS=0 clamped to TCP_MIN_MSS (64) with positive Cap");
    uint32_t b3 = c3->status->sent_seq;
    c3->serverSendGso(200);
    check(c3->sent.size() == 4
          && c3->sent[0].len == 64 && c3->sent[1].len == 64
          && c3->sent[2].len == 64 && c3->sent[3].len == 8,
          "case13c: non-GSO tcpSend segmented 200B into 64+64+64+8");
    c3->clearSent();
    g_fake_now_ms += 10;
    for (int i = 0; i < 3; i++) {
        c3->sendClientPkt(kClientIsn + 1, b3, TH_ACK, kInitWindow, {{b3 + 64, b3 + 200}});
    }
    do_delayjob();
    check(c3->sent.size() == 1 && c3->sent[0].seq == b3 && c3->sent[0].len == 64,
          "case13c: non-GSO fast retransmit sent missing 64B segment");
}

} // namespace

int main() {
    test_sack_fast_retransmit_no_tail();
    test_partial_ack_newreno();
    test_pure_dsack_ignored();
    test_upload_winupdate_and_old_ack_window();
    test_nosack_fast_retransmit_single_mss();
    test_dup_syn_no_rto();
    test_rto_single_mss_and_loss_clock();
    test_same_ms_dedup_and_retrans_second_loss();
    test_sack_sanitization_edge_cases();
    test_seq_and_time_wraparound();
    test_fin_sack_closeproc_and_rst_cleanup();
    test_keepalive_multihole_storm_and_rtt_convergence();
    test_round3_regressions();
    printf("tcp_test finished with %d failure(s)\n", g_failures);
    return g_failures == 0 ? 0 : 1;
}
