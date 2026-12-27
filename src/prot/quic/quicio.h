//
// Created by choury on 2021/6/20.
//

#ifndef SPROXY_QUICIO_H
#define SPROXY_QUICIO_H

#include "prot/netio.h"
#include "prot/memio.h"
#include "quic_qos.h"
#include <openssl/ssl.h>
#include <openssl/x509v3.h>


#define QUIC_CID_LEN     20
#define QUIC_MAX_CONNECTION_IDS 64
//初始流数限额：对端同时打开的流数上限(流完成后释放额度)
#define QUIC_MAX_STREAMS MAX_CONCURRENT_REQS

/*
       o
       | Create Stream (Sending)
       | Peer Creates Bidirectional Stream
       v
   +-------+
   | Ready | Send RESET_STREAM
   |       |-----------------------.
   +-------+                       |
       |                           |
       | Send STREAM /             |
       |      STREAM_DATA_BLOCKED  |
       v                           |
   +-------+                       |
   | Send  | Send RESET_STREAM     |
   |       |---------------------->|
   +-------+                       |
       |                           |
       | Send STREAM + FIN         |
       v                           v
   +-------+                   +-------+
   | Data  | Send RESET_STREAM | Reset |
   | Sent  |------------------>| Sent  |
   +-------+                   +-------+
       |                           |
       | Recv All ACKs             | Recv ACK
       v                           v
   +-------+                   +-------+
   | Data  |                   | Reset |
   | Recvd |                   | Recvd |
   +-------+                   +-------+
 */

/*
       o
       | Recv STREAM / STREAM_DATA_BLOCKED / RESET_STREAM
       | Create Bidirectional Stream (Sending)
       | Recv MAX_STREAM_DATA / STOP_SENDING (Bidirectional)
       | Create Higher-Numbered Stream
       v
   +-------+
   | Recv  | Recv RESET_STREAM
   |       |-----------------------.
   +-------+                       |
       |                           |
       | Recv STREAM + FIN         |
       v                           |
   +-------+                       |
   | Size  | Recv RESET_STREAM     |
   | Known |---------------------->|
   +-------+                       |
       |                           |
       | Recv All Data             |
       v                           v
   +-------+ Recv RESET_STREAM +-------+
   | Data  |--- (optional) --->| Reset |
   | Recvd |  Recv All Data    | Recvd |
   +-------+<-- (optional) ----+-------+
       |                           |
       | App Read All Data         | App Read Reset
       v                           v
   +-------+                   +-------+
   | Data  |                   | Reset |
   | Read  |                   | Read  |
   +-------+                   +-------+
 */

class Quic_server;


class QuicBase {
protected:
    SslStats sslStats = SslStats::Idel;
    SSL_CTX* ctx = nullptr;  // server will be null
    SSL *ssl = nullptr;
    bool isClosing = false;
    bool migrating = false;
    bool hasParam = false;
#ifdef HAVE_ECH
    //doSslConnect时记录的目标域名，ECH被拒时用于更新ech缓存
    char ech_hostname[DOMAINLIMIT] = {0};
#endif

    std::unique_ptr<QuicQos> qos;
    struct quic_context{
        OSSL_ENCRYPTION_LEVEL  level;
        struct quic_secret     write_secret{};
        struct quic_secret     read_secret{};
        bool     hasKey = false;
        size_t   crypto_offset = 0;
        EBuffer  crypto_rb;
    } contexts[4];
    struct cid{
        std::string id;
        char token[16];
    };
    std::vector<std::string> myids;
    size_t myid_idx = 0;
    std::vector<std::string> hisids;
    std::vector<std::string> histoken;
    size_t hisid_idx = 0;
    std::string initToken;
    std::string originDcid;
    struct QuicStreamStatus{
#define STREAM_FLAG_FIN_SENT    0x01   //已经发送了finsize(stream 或者 reset)
#define STREAM_FLAG_FIN_RECVD   0x02   //收到对方发送的fin标记
#define STREAM_FLAG_FIN_DELIVED 0x04   //fin标记已经发送给应用层了
#define STREAM_FLAG_STOP_SENT     0x10
#define STREAM_FLAG_RESET_RECVD   0x20  //打了这个标记意味者后续数据不会再上送到应用层
#define STREAM_FLAG_RESET_DELIVERED 0x40
#define STREAM_FLAG_BLOCKED         0x80
        uint32_t flags = 0;
        size_t   my_offset = 0;
        size_t   his_offset = 0;
        size_t   finSize = 0;
        uint64_t my_max_data = 0;
        uint64_t his_max_data = 0;
        EBuffer  rb;
    };
    size_t   rblen = 0;
    uint64_t nextLocalUbiId;
    uint64_t nextRemoteUbiId;
    uint64_t nextLocalBiId;
    uint64_t nextRemoteBiId;
    std::map <uint64_t, QuicStreamStatus> streammap;
    std::list<quic_frame> fullq;  //被流控挡住的待发stream帧
    size_t   fullq_bytes = 0;
    uint64_t next_wake_id = 0;
    std::deque<Buffer*> datagrams;

    uint64_t max_idle_timeout = 120000;
    size_t his_max_payload_size = 1200;
    uint64_t his_max_data = 0;
    uint64_t his_max_stream_data_bidi_local = 0;
    uint64_t his_max_stream_data_bidi_remote = 0;
    uint64_t his_max_stream_data_uni = 0;
    uint64_t his_max_streams_bidi = 0;
    uint64_t his_max_streams_uni = 0;
    uint64_t his_max_ack_delay = 0;
    uint64_t his_max_datagram_frame_size = 0;

    uint64_t my_sent_data = 0;
    uint64_t my_sent_data_total = 0;
    uint64_t my_received_data = 0;
    uint64_t my_received_data_total = 0;
    uint64_t received_packets = 0;
    uint64_t my_received_max_bidistream_id = 0;
    uint64_t my_received_max_unistream_id = 0;
    size_t my_max_payload_size = 1400;
    uint64_t my_max_data = MAX_BUF_LEN;
    uint64_t my_max_stream_data_bidi_local = BUF_LEN;
    uint64_t my_max_stream_data_bidi_remote = BUF_LEN;
    uint64_t my_max_stream_data_uni = BUF_LEN;
    uint64_t my_max_streams_bidi = QUIC_MAX_STREAMS;
    uint64_t my_max_streams_uni = QUIC_MAX_STREAMS;
    uint64_t remote_bi_released = 0;
    uint64_t remote_ubi_released = 0;
    uint64_t my_max_datagram_frame_size = 65535;

    uint32_t chosen_version = QUIC_VERSION_1;

    void sinkData(uint64_t id, QuicStreamStatus& status);
    void sinkData(uint64_t id);
    void reorderData();
    //walkPacket原地解密解帧：buff独占时零拷贝，共享时由COW自动分裂
    void walkPacket(Buffer&& buff);

    void generateCid();
    // Connection migration methods (server-side path validation)
    void generateNewConnectionId();
    size_t generateParams(char data[QUIC_INITIAL_LIMIT]);
    void getParams(const uint8_t* data, size_t len);
    quic_context* getContext(uint8_t type);
    void dropkey(OSSL_ENCRYPTION_LEVEL level);

    enum class FrameResult{
        ok,
        error,
    };
    virtual FrameResult handleCryptoFrame(quic_context* context, const quic_crypto* crypto);
    virtual FrameResult handleStreamFrame(uint64_t type, const quic_stream* stream);
    virtual FrameResult handleResetFrame(const quic_reset *stream);
    virtual FrameResult handleHandshakeFrames(quic_context* context, const quic_frame& frame);
    virtual FrameResult handleFrames(quic_context* context, quic_frame& frame); //datagram帧会移出Buffer所有权
    virtual FrameResult handlePathResponseFrame(const char* /*response*/) {
        return FrameResult::ok;
    };

    std::function<int(const quic_pkt_header* header, std::deque<quic_frame>& frames)> walkHandler;
    virtual int handleHandshakePacket(const quic_pkt_header* header, std::deque<quic_frame>& frames);
    virtual int handleRetryPacket(const quic_pkt_header* header);
    virtual int handle1RttPacket(const quic_pkt_header* header, std::deque<quic_frame>& frames);
    virtual int handlePacket(const quic_pkt_header* header, std::deque<quic_frame>& frames);
    bool checkStatelessReset(const void* may_be_token);

    using iterator = typename decltype(streammap)::iterator;
    iterator openStream(uint64_t id);
    void cleanStream(uint64_t id);
    bool expandStreams(uint64_t bidi, uint64_t uni);
    bool isLocal(uint64_t id);
    static bool isBidirect(uint64_t id);

    size_t envelopLen(OSSL_ENCRYPTION_LEVEL level, uint64_t pn, uint64_t ack, size_t len);
    //明文封装加密到out(容量out_cap)，返回报文总长，失败返回0
    size_t envelop(OSSL_ENCRYPTION_LEVEL level, uint64_t pn, uint64_t ack,
                   const char* in, size_t len, void* out, size_t out_cap);
    std::list<quic_packet_pn> send(OSSL_ENCRYPTION_LEVEL level,
                                   uint64_t pn, uint64_t ack,
                                   std::list<quic_frame>& pend_frames, size_t window);
    void resendFrames(pn_namespace* ns, quic_frame frame);


    void notifyBlocked(uint64_t id);
    int64_t localSendWindow();
    void wakeStreams();
    Job keepAlive_timer = nullptr;
    void keepAlive_action();
    Job disconnect_timer = nullptr;
    void disconnect_action();
    Job close_timer = nullptr;

    virtual size_t getWritableSize() = 0;
    virtual ssize_t writem(const struct iovec *iov, int iovcnt) = 0;
    virtual void onError(int type, int code) = 0;
    virtual size_t onRead(Buffer&& bb) = 0;
    virtual void onWrite(uint64_t id) = 0;
    virtual void onReset(uint64_t id, uint32_t error) = 0;
    virtual void onConnected() = 0;
    virtual void onCidChange(const std::string& /*cid*/, bool /*retired*/) {}

    // QUIC Datagram support (RFC 9221)
    virtual void onDatagram(Buffer&& bb) = 0;
public:
    explicit QuicBase(const char* hostname);
    explicit QuicBase(SSL_CTX* ctx);

    ~QuicBase();


    static int set_encryption_secrets(SSL *ssl, OSSL_ENCRYPTION_LEVEL level,
                                      const uint8_t *read_secret,
                                      const uint8_t *write_secret, size_t secret_len);
    static int set_read_secret(SSL* ssl, OSSL_ENCRYPTION_LEVEL level,
                               const SSL_CIPHER* cipher,
                               const uint8_t* secret, size_t secret_len);
    static int set_write_secret(SSL* ssl, OSSL_ENCRYPTION_LEVEL level,
                                const SSL_CIPHER* cipher,
                                const uint8_t* secret, size_t secret_len);
    static int add_handshake_data(SSL *ssl, OSSL_ENCRYPTION_LEVEL level,
                                  const uint8_t *data, size_t len);
    static int flush_flight(SSL *ssl);
    static int send_alert(SSL *ssl, OSSL_ENCRYPTION_LEVEL level, uint8_t alert);

    int doSslConnect(const char* hostname);
    void walkPackets(Buffer&& buff);
    void sendData(Buffer&& bb);
    void sendDatagram(Buffer&& bb);
    void reset(uint64_t id, uint32_t code);
    void close(uint64_t error);

    bool idle(uint64_t id);
    bool canSend(uint64_t id, bool checkWindow = false);
    ssize_t window(uint64_t id);
    size_t rlength(uint64_t id);
    void getAlpn(const unsigned char **s, unsigned int * len);
    int setAlpn(const unsigned char *s, unsigned int len);
    uint64_t createBiStream();
    uint64_t createUbiStream();
    NetStat netStat() const {
        return {qos->rtt.smoothed_rtt, qos->packets_sent, received_packets, qos->lost_packets_count};
    }
    void dump(Dumper dp, void* param);
    size_t mem_usage();
};

struct IQuicCallback: public ISocketCallback {
    std::function<void(uint64_t id, uint32_t error)> resetCB = [](uint64_t, uint32_t){};
    std::function<void(Buffer&& bb)> datagramCB = [](Buffer&&){};

    template<typename F>
    std::shared_ptr<IQuicCallback> onReset(F&& func) {
        resetCB = std::forward<F>(func);
        return std::dynamic_pointer_cast<IQuicCallback>(shared_from_this());
    }

    template<typename F>
    std::shared_ptr<IQuicCallback> onDatagram(F&& func) {
        datagramCB = std::forward<F>(func);
        return std::dynamic_pointer_cast<IQuicCallback>(shared_from_this());
    }

    static std::shared_ptr<IQuicCallback> create() {
        return std::make_shared<IQuicCallback>();
    }
};

class QuicRWer: public QuicBase, public SocketRWer {
protected:
    Quic_server* server = nullptr;

    // Connection migration support
    struct PathInfo {
        sockaddr_storage local_addr;
        sockaddr_storage remote_addr;
        bool validated = false;
        uint32_t challenge_time = 0;
        char challenge_data[8];
    };
    std::vector<PathInfo> paths;
    size_t active_path_idx = 0;
    Job path_validation_timer = nullptr;

    virtual size_t getWritableSize()  override {
        return sndbufLeft();
    };
    virtual ssize_t writem(const struct iovec *iov, int iovcnt) override;
    virtual void onConnected() override;
    virtual void onError(int type, int code) override;
    virtual size_t onRead(Buffer&& bb) override;
    virtual void onDatagram(Buffer&& bb) override;
    virtual void onWrite(uint64_t id) override;
    virtual void onReset(uint64_t id, uint32_t error) override;
    virtual void onCidChange(const std::string& cid, bool retired) override;
    virtual int handleRetryPacket(const quic_pkt_header* header) override;
    virtual FrameResult handlePathResponseFrame(const char* response) override;

    virtual void waitconnectHE(RW_EVENT events) override;
    virtual void closeHE(RW_EVENT events) override;
    virtual void ErrorHE(int type, int code) override;
    virtual void ReadData() override;
    virtual void ConsumeRData(uint64_t id) override;
    virtual size_t rlength(uint64_t id) override;
    //握手前应用DNS查到的ech配置(或GREASE)，仅在客户端连接上调用
    void apply_ech();

    void pathValidationTimeout();
public:
    explicit QuicRWer(const Destination& dest, std::shared_ptr<IRWerCallback> cb);
    explicit QuicRWer(int fd, const sockaddr_storage *peer, SSL_CTX *ctx, Quic_server* server);
    virtual void Send(Buffer&& bb) override;
    virtual void Unblock(uint64_t id) override;
    virtual void Close() override;
    virtual bool isTls() override {
        return true;
    }
    virtual bool IsConnected() override;
    virtual bool idle(uint64_t id) override {
        return QuicBase::idle(id);
    }
    virtual ssize_t cap(uint64_t id) override {
        return window(id);
    }

    ~QuicRWer();

    // build socket connection for validated path (server-side migration)
    int buildFdToAddress(const sockaddr_storage* local_addr, const sockaddr_storage* remote_addr);
    void sendPathChallenge(const sockaddr_storage* local_addr, const sockaddr_storage* remote_addr);
    bool sendFrameDirectly(const quic_frame& frame, const sockaddr_storage* remote_addr);
    // Trigger immediate connection migration
    bool triggerMigration();
    void resolveForMigration();
    static void MigrationDnscallback(const Host_Result& result);

    virtual void dump_status(Dumper dp, void* param) override;
    virtual NetStat getNetStat() override;
    virtual size_t mem_usage() override;
};

class QuicMer: public QuicBase, public MemRWer {
protected:
    virtual size_t getWritableSize()  override;
    virtual ssize_t writem(const struct iovec *iov, int iovcnt) override;
    virtual void onConnected() override;
    virtual void onError(int type, int code) override;
    virtual size_t onRead(Buffer&& bb) override;
    virtual void onDatagram(Buffer&& bb) override;
    virtual void onWrite(uint64_t id) override;
    virtual void onReset(uint64_t id, uint32_t error) override;

    virtual void defaultHE(RW_EVENT events) override;
    virtual void push_data(Buffer&& bb) override;
    virtual void Send(Buffer&& bb) override;
    virtual void ConsumeRData(uint64_t) override;
    virtual size_t rlength(uint64_t id) override;
public:
    explicit QuicMer(SSL_CTX *ctx,
                    const Addr& src, const Addr& dst,
                    std::shared_ptr<IMemRWerCallback> _cb);

    virtual bool isTls() override {
        return true;
    }
    virtual bool IsConnected() override;
    virtual bool idle(uint64_t id) override {
        return QuicBase::idle(id);
    }
    virtual ssize_t cap(uint64_t id) override {
        return window(id);
    }
    virtual size_t bufsize() override {
        return MAX_BUF_LEN - rblen;
    }

    virtual void Unblock(uint64_t id) override;
    virtual void Close() override;
    virtual void dump_status(Dumper dp, void* param) override;
    virtual NetStat getNetStat() override;
    virtual size_t mem_usage() override;
};

#endif //SPROXY_QUICIO_H
