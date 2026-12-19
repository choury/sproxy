#include "ip_pack.h"
#include "common/common.h"
#include "misc/buffer.h"

#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <assert.h>

bool checksum_offload = false;

void set_checksum_offload(bool enable) {
    checksum_offload = enable;
}


bool operator<(const sockaddr_storage& a, const sockaddr_storage& b) {
    return memcmp(&a, &b, sizeof(sockaddr_storage)) < 0;
}

/*
 * Pseudo-header used for checksumming; this header should never
 * reach the wire
 */
typedef struct pseudo_hdr {
    in_addr src;
    in_addr dst;
    unsigned char mbz;
    unsigned char proto;
    uint16_t len;
} __attribute__((packed)) pseudo_hdr;

typedef struct pseudo_hdr6 {
    in6_addr src;
    in6_addr dst;
    uint32_t len;
    uint8_t zero[3];
    uint8_t proto;
} __attribute__((packed)) pseudo_hdr6;

typedef struct tcp_opt{
    uint8_t kind;
    uint8_t length;
    uint8_t data[0];
} __attribute__((packed)) tcp_opt;

/*
 * TCP timestamp struct
 */
typedef struct tcp_timestamp {
    uint8_t kind;
    uint8_t length;
    uint32_t tsval;
    uint32_t tsecr;
} __attribute__((packed)) tcp_timestamp;

/*
 * TCP Maximum Segment Size
 */
typedef struct tcp_mss {
    uint8_t kind;
    uint8_t length;
    uint16_t mss;
} __attribute__((packed)) tcp_mss;

typedef struct tcp_windowscale{
    uint8_t kind;
    uint8_t length;
    uint8_t scale;
} __attribute__((packed)) tcp_windowscale;

struct tcp_sack_content {
    uint32_t left;
    uint32_t right;
} __attribute__((packed));
typedef struct tcp_sack{
    uint8_t kind;
    uint8_t length;
    struct tcp_sack_content data[0];
} __attribute__((packed)) tcp_sack;

/**
  * calculate checksum in ip/tcp header
  */
static uint16_t checksum16(const uint8_t *addr, int len) {
    long sum = 0;

    while (len > 1) {
        sum += (*addr++) << 8;
        sum += *addr++;
        len -= 2;
    }
    if (len > 0)
        sum += (*addr)<<8;

    while (sum >> 16)
        sum = (sum & 0xffff) + (sum >> 16);

    return ~(uint16_t)sum;
}


static uint16_t ip_checksum(const ip* ip_hdr, uint8_t protocol, Buffer& bb, size_t size){
    if(ip_hdr == nullptr){
        return 0;
    }

    size_t len = bb.len;
    /* pseudo header used for checksumming */
    bb.reserve(-(int) sizeof(pseudo_hdr));
    pseudo_hdr *phdr = (struct pseudo_hdr *)bb.mutable_data();
    phdr->src = ip_hdr->ip_src;
    phdr->dst = ip_hdr->ip_dst;
    phdr->mbz = 0;
    phdr->proto = protocol;
    phdr->len = htons(len);
    /* tcp checksum */
    uint16_t cksum = checksum16((uint8_t*)phdr, sizeof(*phdr) + size);
    bb.reserve(sizeof(pseudo_hdr));
    return htons(cksum);
}

static uint16_t ip6_checksum(const ip6_hdr* ip_hdr, uint8_t protocol, Buffer& bb, size_t size){
    if(ip_hdr == nullptr){
        return 0;
    }
    size_t len = bb.len;
    /* pseudo header used for checksumming */
    bb.reserve(-(char) sizeof(pseudo_hdr6));
    pseudo_hdr6 *phdr = (struct pseudo_hdr6 *)bb.mutable_data();
    phdr->src = ip_hdr->ip6_src;
    phdr->dst = ip_hdr->ip6_dst;
    memset(phdr->zero, 0, sizeof(phdr->zero));
    phdr->proto = protocol;
    phdr->len = htonl(len);
    /* tcp checksum */
    uint16_t cksum = checksum16((uint8_t*)phdr, sizeof(*phdr) + size);
    bb.reserve(sizeof(pseudo_hdr6));
    return htons(cksum);
}

Icmp::Icmp() {
    memset(&icmp_hdr, 0, sizeof(icmp_hdr));
}

Icmp::Icmp(const Icmp *icmp) {
    memcpy(&icmp_hdr, &icmp->icmp_hdr, sizeof(icmp_hdr));
    valid = icmp->valid;
}

Icmp::Icmp(const char* packet, size_t len){
    if(len < sizeof(icmp_hdr)){
        LOGE("Invalid ICMP header length: %zu bytes\n", len);
        valid = false;
        return;
    }
    memcpy(&icmp_hdr, packet, sizeof(icmp_hdr));
}


void Icmp::print() const {
    LOGD(DVPN,"ICMP header: "
    "type: %d, "
    "code: %d, "
    "checksum: %d\n",

        icmp_hdr.type,
        icmp_hdr.code,
        icmp_hdr.checksum
    );
}

Icmp* Icmp::settype(uint8_t type) {
    icmp_hdr.type = type;
    return this;
}

Icmp* Icmp::setcode(uint8_t code) {
    icmp_hdr.code = code;
    return this;
}

Icmp* Icmp::setid(uint16_t id){
    assert(icmp_hdr.type == ICMP_ECHO || icmp_hdr.type == ICMP_ECHOREPLY);
    icmp_hdr.un.echo.id = htons(id);
    return this;
}

Icmp* Icmp::setseq(uint16_t seq){
    assert(icmp_hdr.type == ICMP_ECHO || icmp_hdr.type == ICMP_ECHOREPLY);
    icmp_hdr.un.echo.sequence = htons(seq);
    return this;
}

Icmp* Icmp::setmtu(uint16_t mtu) {
    icmp_hdr.un.frag.mtu = htons(mtu);
    return this;
}

uint8_t Icmp::gettype() const {
    return icmp_hdr.type;
}

uint8_t Icmp::getcode() const {
    return icmp_hdr.code;
}

uint16_t Icmp::getid() const {
    if(icmp_hdr.type == ICMP_ECHO || icmp_hdr.type == ICMP_ECHOREPLY){
        return ntohs(icmp_hdr.un.echo.id);
    }
    return 0;
}

uint16_t Icmp::getseq() const {
    if(icmp_hdr.type == ICMP_ECHO || icmp_hdr.type == ICMP_ECHOREPLY) {
        return ntohs(icmp_hdr.un.echo.sequence);
    }
    return 0;
}

uint16_t Icmp::getmtu() const {
    return ntohs(icmp_hdr.un.frag.mtu);
}

void Icmp::build_packet(Buffer& bb) {
    bb.reserve(-(char) sizeof(icmp_hdr));
    char* packet = (char *)bb.mutable_data();
    icmp_hdr.checksum = 0;
    memcpy(packet, &icmp_hdr, sizeof(icmp_hdr));
    if(!checksum_offload) {
        ((icmp *)packet)->icmp_cksum = htons(checksum16((uint8_t*) packet, bb.len));
    }
}

Icmp6::Icmp6() {
    memset(&icmp_hdr, 0, sizeof(icmp_hdr));
    memset(&nd_target, 0, sizeof(nd_target));
    nd_opt_len = 0;
}

Icmp6::Icmp6(const Icmp6 *icmp6) {
    memcpy(&icmp_hdr, &icmp6->icmp_hdr, sizeof(icmp_hdr));
    nd_target = icmp6->nd_target;
    nd_opt_len = icmp6->nd_opt_len;
    memcpy(nd_opt, icmp6->nd_opt, nd_opt_len);
    valid = icmp6->valid;
}

Icmp6::Icmp6(const char* packet, size_t len){
    if(len < sizeof(icmp_hdr)){
        LOGE("Invalid ICMPV6 header length: %zu bytes\n", len);
        valid = false;
        return;
    }
    memcpy(&icmp_hdr, packet, sizeof(icmp_hdr));

    if(icmp_hdr.icmp6_type == ND_NEIGHBOR_SOLICIT || icmp_hdr.icmp6_type == ND_NEIGHBOR_ADVERT) {
        if(len < sizeof(icmp6_hdr) + sizeof(in6_addr)) {
            LOGE("Invalid NDP packet length: %zu bytes\n", len);
            valid = false;
            return;
        }
        memcpy(&nd_target, packet + sizeof(icmp6_hdr), sizeof(in6_addr));

        const uint8_t* opts = reinterpret_cast<const uint8_t*>(packet + sizeof(icmp6_hdr) + sizeof(in6_addr));
        size_t opts_len = len - sizeof(icmp6_hdr) - sizeof(in6_addr);
        while(opts_len >= 2) {
            uint8_t opt_type = opts[0];
            uint8_t opt_len = opts[1];
            if(opt_len == 0) break;
            if(opt_type == ND_OPT_SOURCE_LINKADDR && opt_len == 1 && opts_len >= 8) {
                memcpy(nd_opt, opts, 8);
                nd_opt_len = 8;
                break;
            }
            opts += opt_len * 8;
            opts_len -= opt_len * 8;
        }
    }
}

void Icmp6::print() const {
    if(icmp_hdr.icmp6_type == ND_NEIGHBOR_SOLICIT || icmp_hdr.icmp6_type == ND_NEIGHBOR_ADVERT) {
        char target[INET6_ADDRSTRLEN];
        inet_ntop(AF_INET6, &nd_target, target, sizeof(target));
        LOGD(DVPN, "ICMPV6 NDP: type: %d, code: %d, target: %s\n",
            icmp_hdr.icmp6_type, icmp_hdr.icmp6_code, target);
        return;
    }
    LOGD(DVPN,"ICMPV6 header: "
    "type: %d, "
    "code: %d, "
    "checksum: %d\n",

        icmp_hdr.icmp6_type,
        icmp_hdr.icmp6_code,
        icmp_hdr.icmp6_cksum
    );
}

Icmp6* Icmp6::settype(uint8_t type) {
    icmp_hdr.icmp6_type = type;
    return this;
}

Icmp6* Icmp6::setcode(uint8_t code) {
    icmp_hdr.icmp6_code = code;
    return this;
}

Icmp6* Icmp6::setid(uint16_t id){
    assert(icmp_hdr.icmp6_type == ICMP6_ECHO_REQUEST || icmp_hdr.icmp6_type == ICMP6_ECHO_REPLY);
    icmp_hdr.icmp6_id = htons(id);
    return this;
}

Icmp6* Icmp6::setseq(uint16_t seq){
    assert(icmp_hdr.icmp6_type == ICMP6_ECHO_REQUEST || icmp_hdr.icmp6_type == ICMP6_ECHO_REPLY);
    icmp_hdr.icmp6_seq = htons(seq);
    return this;
}

Icmp6* Icmp6::setmtu(uint32_t mtu) {
    icmp_hdr.icmp6_mtu = htonl(mtu);
    return this;
}

uint8_t Icmp6::gettype() const {
    return icmp_hdr.icmp6_type;
}

uint8_t Icmp6::getcode() const {
    return icmp_hdr.icmp6_code;
}

uint16_t Icmp6::getid() const {
    if(icmp_hdr.icmp6_type == ICMP6_ECHO_REQUEST || icmp_hdr.icmp6_type == ICMP6_ECHO_REPLY){
        return ntohs(icmp_hdr.icmp6_id);
    }
    return 0;
}

uint16_t Icmp6::getseq() const {
    if(icmp_hdr.icmp6_type == ICMP6_ECHO_REQUEST || icmp_hdr.icmp6_type == ICMP6_ECHO_REPLY) {
        return ntohs(icmp_hdr.icmp6_seq);
    }
    return 0;
}

uint32_t Icmp6::getmtu() const {
    return ntohl(icmp_hdr.icmp6_mtu);
}

Icmp6* Icmp6::settarget(const in6_addr& addr) {
    nd_target = addr;
    return this;
}

Icmp6* Icmp6::setndflags(uint32_t flags) {
    icmp_hdr.icmp6_dataun.icmp6_un_data32[0] = flags;
    return this;
}

Icmp6* Icmp6::settlla(const uint8_t addr[6]) {
    nd_opt[0] = ND_OPT_TARGET_LINKADDR;
    nd_opt[1] = 1;
    memcpy(nd_opt + 2, addr, 6);
    nd_opt_len = 8;
    return this;
}

in6_addr Icmp6::gettarget() const {
    return nd_target;
}

bool Icmp6::getslla(uint8_t addr[6]) const {
    if(icmp_hdr.icmp6_type != ND_NEIGHBOR_SOLICIT) return false;
    if(nd_opt_len < 8 || nd_opt[0] != ND_OPT_SOURCE_LINKADDR) return false;
    memcpy(addr, nd_opt + 2, 6);
    return true;
}

void Icmp6::build_packet(const ip6_hdr* ip_hdr, Buffer& bb) {
    if(icmp_hdr.icmp6_type == ND_NEIGHBOR_SOLICIT || icmp_hdr.icmp6_type == ND_NEIGHBOR_ADVERT) {
        bb.reserve(-(int)(sizeof(in6_addr) + nd_opt_len));
        auto* p = static_cast<char*>(bb.mutable_data());
        memcpy(p, &nd_target, sizeof(in6_addr));
        if(nd_opt_len > 0) {
            memcpy(p + sizeof(in6_addr), nd_opt, nd_opt_len);
        }
    }

    bb.reserve(-(char) sizeof(icmp_hdr));
    char* packet = (char *) bb.mutable_data();
    icmp_hdr.icmp6_cksum = 0;
    memcpy(packet, &icmp_hdr, sizeof(icmp_hdr));
    if(checksum_offload) {
        ((icmp6_hdr *)packet)->icmp6_cksum = ~ip6_checksum(ip_hdr, IPPROTO_ICMPV6, bb, 0);
    }else{
        ((icmp6_hdr *)packet)->icmp6_cksum = ip6_checksum(ip_hdr, IPPROTO_ICMPV6, bb, bb.len);
    }
}

Tcp::Tcp(const Tcp *tcp) {
    memcpy(&tcp_hdr, &tcp->tcp_hdr, sizeof(tcp_hdr));
    valid = tcp->valid;
    //hdrlen = tcp->hdrlen;
    tcpoptlen = tcp->tcpoptlen;
    if(tcpoptlen){
        tcpopt = (char *)malloc(tcpoptlen);
        memcpy(tcpopt, tcp->tcpopt, tcpoptlen);
    }
}

Tcp::Tcp(const char* packet, size_t len){
    memcpy(&tcp_hdr, packet, sizeof(struct tcphdr));
    uint8_t hdrlen = tcp_hdr.th_off * 4;
    if (hdrlen < 20) {
        LOGE("Invalid TCP header length: %u bytes\n", hdrlen);
        valid = false;
        return;
    }
    if( len < hdrlen){
        LOGE("Invalid TCP packet length: %zu bytes\n", len);
        valid = false;
        return;
    }
    tcpoptlen = hdrlen - sizeof(struct tcphdr);
    if(tcpoptlen){
        tcpopt = (char *)malloc(tcpoptlen);
        memcpy(tcpopt, packet+sizeof(struct tcphdr), tcpoptlen);
        // validate tcp options
        tcp_opt* opt = (tcp_opt *)tcpopt;
        size_t olen = tcpoptlen;
        while(olen > 0) {
            if(opt->kind == TCPOPT_EOL)
                break;
            if(opt->kind == TCPOPT_NOP){
                olen--;
                opt = (tcp_opt*)((char*)opt + 1);
                continue;
            }
            if(opt->length < 2) {
                LOGE("Invalid TCP option length: kind=%d, length=%d\n", opt->kind, opt->length);
                free(tcpopt);
                tcpopt = nullptr;
                tcpoptlen = 0;
                valid = false;
                return;
            }
            if(opt->length > olen) {
                LOGE("TCP option overflow: kind=%d, length=%d, remaining=%zu\n", opt->kind, opt->length, olen);
                free(tcpopt);
                tcpopt = nullptr;
                tcpoptlen = 0;
                valid = false;
                return;
            }
            olen -= opt->length;
            opt = (tcp_opt*)((char*)opt + opt->length);
        }
    }
}

Tcp::Tcp(uint16_t sport, uint16_t dport){
    memset(&tcp_hdr, 0, sizeof(tcphdr));

    tcp_hdr.th_sport = htons(sport);
    tcp_hdr.th_dport = htons(dport);

    tcp_hdr.th_off = 5;
    //hdrlen = sizeof(tcp_hdr);
}

Tcp::~Tcp() {
    free(tcpopt);
}



Tcp* Tcp::setseq(uint32_t seq) {
    tcp_hdr.th_seq = htonl(seq);
    return this;
}


Tcp* Tcp::setack(uint32_t ack) {
    tcp_hdr.th_ack = htonl(ack);
    return this;
}

Tcp* Tcp::setwindow(uint32_t window) {
    if(window > TCP_MAXWIN){
        tcp_hdr.th_win = htons(TCP_MAXWIN);
    }else{
        tcp_hdr.th_win = htons(window);
    }
    return this;
}

Tcp* Tcp::setflag(uint8_t flag) {
    ((uint8_t *)&tcp_hdr)[13] = flag;
    return this;
}

Tcp* Tcp::addflag(uint8_t flag) {
    ((uint8_t *)&tcp_hdr)[13] |= flag;
    return this;
}


/**
 * Build TCP timestamp option
 * tcpopt points to possibly already existing TCP options
 * so inspect current TCP option length (tcpopt_len)
 */
Tcp* Tcp::settimestamp(uint32_t tsval, uint32_t tsecr) {
    tcp_opt* opt = (tcp_opt *)tcpopt;
    size_t len = tcpoptlen;

    while (len > 0 && opt) {
        if (opt->kind == TCPOPT_EOL) {
            break;
        }
        if (opt->kind == TCPOPT_NOP) {
            len--;
            opt = (tcp_opt*)((char *)opt + 1);
            continue;
        }
        if (opt->kind == TCPOPT_TIMESTAMP) {
            assert(opt->length == TCPOLEN_TIMESTAMP);
            auto *timestamp = (tcp_timestamp *)opt;
            timestamp->tsval = htonl(tsval);
            timestamp->tsecr = htonl(tsecr);
            return this;
        }
        len -= opt->length;
        opt = (tcp_opt*)((char *)opt + opt->length);
    }

    if (tcpopt) {
        tcpopt = (char *) realloc(tcpopt, tcpoptlen + sizeof(tcp_timestamp));
    } else{
        assert(tcpoptlen == 0);
        tcpopt = (char *) malloc(sizeof(tcp_timestamp));
    }

    tcp_timestamp *t = (tcp_timestamp *)(tcpopt+tcpoptlen);

    memset(t, TCPOPT_NOP, sizeof(tcp_timestamp));
    t->kind = TCPOPT_TIMESTAMP;
    t->length = TCPOLEN_TIMESTAMP;

    t->tsval = htonl(tsval);
    t->tsecr = htonl(tsecr);

    tcpoptlen += sizeof(tcp_timestamp);
    return this;
}

/**
 * Build TCP Maximum Segment Size option
 */
Tcp* Tcp::setmss(uint16_t mss) {
    if (tcpopt) {
        tcpopt = (char *)realloc(tcpopt, tcpoptlen + sizeof(tcp_mss));
    } else{
        assert(tcpoptlen == 0);
        tcpopt = (char *) malloc(sizeof(tcp_mss));
    }
    struct tcp_mss *t = (tcp_mss *)(tcpopt + tcpoptlen);

    memset(t, TCPOPT_NOP, sizeof(tcp_mss));
    t->kind = TCPOPT_MAXSEG;
    t->length = TCPOLEN_MAXSEG;
    t->mss = htons(mss);

    tcpoptlen += sizeof(tcp_mss);

    return this;
}

Tcp* Tcp::setwindowscale(uint8_t scale) {
    if (tcpopt) {
        tcpopt = (char *)realloc(tcpopt, tcpoptlen + sizeof(tcp_windowscale));
    } else{
        assert(tcpoptlen == 0);
        tcpopt = (char *) malloc(sizeof(tcp_windowscale));
    }
    struct tcp_windowscale *t = (tcp_windowscale *)(tcpopt + tcpoptlen);

    memset(t, TCPOPT_NOP, sizeof(tcp_windowscale));
    t->kind = TCPOPT_WINDOW;
    t->length = TCPOLEN_WINDOW;
    t->scale = scale;

    tcpoptlen += sizeof(tcp_windowscale);
    return this;
}

Tcp *Tcp::setsack(const struct Sack *sack) {
    size_t count = 0;
    const struct Sack* ps = sack;
    while(ps){
        count ++;
        ps = ps->next;
    }
    size_t length = sizeof(tcp_sack) + count * sizeof(tcp_sack_content);
    if (tcpopt) {
        tcpopt = (char *)realloc(tcpopt, tcpoptlen + length);
    } else{
        assert(tcpoptlen == 0);
        tcpopt = (char *) malloc(length);
    }
    struct tcp_sack* s = (tcp_sack*)(tcpopt + tcpoptlen);
    memset(s, TCPOPT_NOP, length);
    if(count == 0) {
        s->kind = TCPOPT_SACK_PERMITTED;
    }else{
        s->kind = TCPOPT_SACK;
    }
    s->length = length;
    for(int i = 0; sack != nullptr; i++){
        s->data[i].left = sack->left;
        s->data[i].right = sack->right;
        sack = sack->next;
    }

    tcpoptlen += length;
    return this;
}

Tcp* Tcp::padoptions() {
    // 必须在 build_packet 之前调用,使 tcpoptlen 固定为 4 的倍数。
    // GSO 的 l4_hdrlen / csum_offset 依赖此长度,若在 build_packet 内部 padding
    // 会导致 header 长度变化而 GSO 参数已固定,checksum 计算错位。
    if (tcpoptlen % 4 == 0) {
        return this;
    }
    size_t length = UpTo(tcpoptlen, 4);
    tcpopt = (char *)realloc(tcpopt, length);
    memset(tcpopt + tcpoptlen, TCPOPT_NOP, length - tcpoptlen);
    tcpoptlen = length;
    return this;
}

void Tcp::build_packet(const ip* ip_hdr, Buffer& bb) {
    if (tcpoptlen % 4) {
        LOGF("TCP options length %zu is not a multiple of 4, call padoptions() before build_packet\n", tcpoptlen);
    }
    uint8_t hdrlen = sizeof(tcphdr) + tcpoptlen;
    tcp_hdr.th_off = hdrlen >> 2;
    tcp_hdr.th_sum = 0;

    bb.reserve(-(char) (hdrlen));
    char* packet = (char *) bb.mutable_data();
    memcpy(packet, &tcp_hdr, sizeof(tcphdr));
    if (tcpoptlen > 0)
        memcpy(packet + sizeof(tcphdr), tcpopt, tcpoptlen); //copy tcp header option to packet

    if(checksum_offload){
        ((tcphdr *)packet)->th_sum = ~ip_checksum(ip_hdr, IPPROTO_TCP, bb, 0);
    }else{
        ((tcphdr *)packet)->th_sum = ip_checksum(ip_hdr, IPPROTO_TCP, bb, bb.len);
    }
}

void Tcp::build_packet(const ip6_hdr* ip_hdr, Buffer& bb) {
    if (tcpoptlen % 4) {
        LOGF("TCP options length %zu is not a multiple of 4, call padoptions() before build_packet\n", tcpoptlen);
    }
    uint8_t hdrlen = sizeof(tcphdr) + tcpoptlen;
    tcp_hdr.th_off = hdrlen >> 2;
    tcp_hdr.th_sum = 0;

    bb.reserve(-(char) (hdrlen));
    char* packet = (char *) bb.mutable_data();
    memcpy(packet, &tcp_hdr, sizeof(tcphdr));
    if (tcpoptlen > 0)
        memcpy(packet + sizeof(tcphdr), tcpopt, tcpoptlen); //copy tcp header option to packet

    if(checksum_offload){
        ((tcphdr *)packet)->th_sum = ~ip6_checksum(ip_hdr, IPPROTO_TCP, bb, 0);
    }else{
        ((tcphdr *)packet)->th_sum = ip6_checksum(ip_hdr, IPPROTO_TCP, bb, bb.len);
    }
}


uint64_t Tcp::getoptions() const {
    tcp_opt* opt = (tcp_opt *)tcpopt;
    size_t len = tcpoptlen;
    uint64_t options = 0;

    while (len > 0 && opt) {
        if (opt->kind == TCPOPT_EOL)
            break;
        if(opt->kind == TCPOPT_NOP){
            len --;
            opt = (tcp_opt*)((char *)opt+1);
            continue;
        }
        if(opt->kind < 64) {
            // the option kind < 64 are allowed
            options |= (1ull << opt->kind);
        }
        len -= opt->length;
        opt = (tcp_opt*)((char *)opt+opt->length);
    }
    return options;
}

uint16_t Tcp::getmss() const{
    tcp_opt* opt = (tcp_opt *)tcpopt;
    size_t len = tcpoptlen;

    while (len > 0 && opt) {
        if (opt->kind == TCPOPT_EOL)
            break;
        if(opt->kind == TCPOPT_NOP){
            len --;
            opt = (tcp_opt*)((char *)opt+1);
            continue;
        }
        if (opt->kind == TCPOPT_MAXSEG && opt->length == TCPOLEN_MAXSEG) {
            struct tcp_mss *t = (tcp_mss *)(opt);
            return ntohs(t->mss);
        }
        len -= opt->length;
        opt = (tcp_opt*)((char *)opt+opt->length);
    }
    return TCP_MSS;
}

/**
 * Parse TCP options and get timestamp if it exists.
 * Return 1 if timestamp valid, 0 for failure
 */
int Tcp::gettimestamp(uint32_t *tsval, uint32_t *tsecr) const{
    if (!tsval || !tsecr)
        return -1;

    tcp_opt* opt = (tcp_opt *)tcpopt;
    size_t len = tcpoptlen;

    while (len > 0 && opt) {
        if (opt->kind == TCPOPT_EOL)
            break;
        if(opt->kind == TCPOPT_NOP){
            len --;
            opt = (tcp_opt*)((char *)opt+1);
            continue;
        }
        if (opt->kind == TCPOPT_TIMESTAMP && opt->length == TCPOLEN_TIMESTAMP) {
            tcp_timestamp *timestamp = (tcp_timestamp *)opt;
            *tsval = ntohl(timestamp->tsval);
            *tsecr = ntohl(timestamp->tsecr);
            return 1;
        }
        len -= opt->length;
        opt = (tcp_opt*)((char *)opt+opt->length);
    }
    return 0;
}

uint8_t Tcp::getwindowscale() const{
    tcp_opt* opt = (tcp_opt *)tcpopt;
    size_t len = tcpoptlen;

    while (len > 0 && opt) {
        if (opt->kind == TCPOPT_EOL)
            break;
        if(opt->kind == TCPOPT_NOP){
            len --;
            opt = (tcp_opt*)((char *)opt+1);
            continue;
        }
        if (opt->kind == TCPOPT_WINDOW && opt->length == TCPOLEN_WINDOW) {
            return opt->data[0];
        }
        len -= opt->length;
        opt = (tcp_opt*)((char *)opt+opt->length);
    }
    return 0;
}

void Tcp::getsack(SackPtr& sack) const {
    sack.reset();
    Sack* head = nullptr;
    Sack** tail = &head;
    tcp_opt* opt = (tcp_opt *)tcpopt;
    size_t len = tcpoptlen;

    while (len > 0 && opt) {
        if (opt->kind == TCPOPT_EOL)
            break;
        if(opt->kind == TCPOPT_NOP){
            len --;
            opt = (tcp_opt*)((char *)opt+1);
            continue;
        }
        if (len < 2 || opt->length < 2 || opt->length > len) {
            break;
        }
        if (opt->kind == TCPOPT_SACK && (opt->length - 2) % 8 == 0) {
            int blocks = (opt->length - 2) / 8;
            for(int i = 0; i < blocks; i++){
                Sack* ns = (struct Sack*)malloc(sizeof(struct Sack));
                if (ns == nullptr) {
                    sack_release(head);
                    return;
                }
                uint32_t raw_left = 0;
                uint32_t raw_right = 0;
                memcpy(&raw_left, opt->data + i * 8, sizeof(uint32_t));
                memcpy(&raw_right, opt->data + i * 8 + 4, sizeof(uint32_t));
                ns->left = ntohl(raw_left);
                ns->right = ntohl(raw_right);
                ns->next = nullptr;
                *tail = ns;
                tail = &ns->next;
            }
        }
        len -= opt->length;
        opt = (tcp_opt*)((char *)opt+opt->length);
    }
    sack.reset(head);
}

void sack_release(Sack* sack){
    Sack* s = sack;
    while(s != nullptr){
        Sack* next = s->next;
        free(s);
        s = next;
    }
}

void SackDeleter::operator()(Sack* sack) const {
    sack_release(sack);
}

uint32_t Tcp::getseq() const {
    return ntohl(tcp_hdr.th_seq);
}

uint32_t Tcp::getack() const {
    return ntohl(tcp_hdr.th_ack);
}

uint16_t Tcp::getsport() const {
    return ntohs(tcp_hdr.th_sport);
}

uint16_t Tcp::getdport() const {
    return ntohs(tcp_hdr.th_dport);
}

uint16_t Tcp::getwindow() const {
    return ntohs(tcp_hdr.th_win);
}


uint8_t Tcp::getflag() const {
    return ((uint8_t *)&tcp_hdr)[13];
}

const char *Tcp::getflags() const {
    static char flags[9];
    memset(flags, 0, sizeof(flags));
    size_t i = 0;
    if(tcp_hdr.th_flags & TH_FIN){
        flags[i++] = 'F';
    }
    if(tcp_hdr.th_flags & TH_SYN){
        flags[i++] = 'S';
    }
    if(tcp_hdr.th_flags & TH_RST){
        flags[i++] = 'R';
    }
    if(tcp_hdr.th_flags & TH_PUSH){
        flags[i++] = 'P';
    }
    if(tcp_hdr.th_flags & TH_ACK){
        flags[i++] = 'A';
    }
    if(tcp_hdr.th_flags & TH_URG){
        flags[i++] = 'U';
    }
#ifdef __APPLE__
    if(tcp_hdr.th_flags & TH_ECE){
        flags[i++] = 'E';
    }
    if(tcp_hdr.th_flags & TH_CWR){
        flags[i++] = 'C';
    }
#endif
    return flags;
}

/**
 * 输出tcp头
 */
void Tcp::print() const{
    LOGD(DVPN,"TCP header: "
    "Src port: %d, "
    "Dst port: %d, "
    "Seq num: %u, "
    "Ack num: %u, "
    "Length: %u, "
    "Flags= %s, "
    "Window size: %d, "
    "Checksum: %d, "
    "Urgent point: %d\n",

         ntohs(tcp_hdr.th_sport),
         ntohs(tcp_hdr.th_dport),
         ntohl(tcp_hdr.th_seq),
         ntohl(tcp_hdr.th_ack),
         tcp_hdr.th_off * 4,
         getflags(),
         ntohs(tcp_hdr.th_win),
         ntohs(tcp_hdr.th_sum),
         ntohs(tcp_hdr.th_urp));

    tcp_opt *opt = (tcp_opt*)tcpopt;
    size_t len = tcpoptlen;
    while(len > 0 && opt){
        if(opt->kind == TCPOPT_EOL){
            break;
        }
        if(opt->kind == TCPOPT_NOP){
            len --;
            opt = (tcp_opt*)((char *)opt+1);
            continue;
        }
        LOGD(DVPN,"TCP option: %d (%d)\n", opt->kind, opt->length);
        len -= opt->length;
        opt = (tcp_opt*)((char *)opt+opt->length);
    }
}

Udp::Udp(const Udp *udp) {
    memcpy(&udp_hdr, &udp->udp_hdr, sizeof(udphdr));
    valid = udp->valid;
}

Udp::Udp(const char* packet, size_t len){
    if(len < sizeof(udphdr)){
        LOGE("Invalid UDP packet length: %zu bytes\n", len);
        valid = false;
        return;
    }
    /* define/compute udp header offset */
    memcpy(&udp_hdr, packet, sizeof(struct udphdr));
    uint16_t udplen = ntohs(udp_hdr.uh_ulen);
    if (udplen < 8) {
        LOGE("Invalid UDP length: %u bytes\n", udplen);
        valid = false;
    }

}


Udp::Udp(uint16_t sport, uint16_t dport) {
    udp_hdr.uh_sport = htons(sport);
    udp_hdr.uh_dport = htons(dport);
    udp_hdr.uh_ulen = htons(sizeof(udphdr));
    udp_hdr.uh_sum = 0;
}


void Udp::build_packet(const ip* ip_hdr, Buffer& bb) {
    udp_hdr.uh_ulen = htons(bb.len + sizeof(udphdr));
    udp_hdr.uh_sum = 0;

    bb.reserve(-(char) sizeof(udphdr));
    char* packet = (char *) bb.mutable_data();
    memcpy(packet, &udp_hdr, sizeof(udphdr));

    if(checksum_offload){
        ((udphdr *)packet)->uh_sum = ~ip_checksum(ip_hdr, IPPROTO_UDP, bb, 0);
    }else{
        ((udphdr *)packet)->uh_sum = ip_checksum(ip_hdr, IPPROTO_UDP, bb, bb.len);
    }
}

void Udp::build_packet(const ip6_hdr* ip_hdr, Buffer& bb) {
    udp_hdr.uh_ulen = htons(bb.len + sizeof(udphdr));
    udp_hdr.uh_sum = 0;

    bb.reserve(-(char) sizeof(udphdr));
    char* packet = (char *)bb.mutable_data();
    memcpy(packet, &udp_hdr, sizeof(udphdr));

    if (checksum_offload) {
        ((udphdr *)packet)->uh_sum = ~ip6_checksum(ip_hdr, IPPROTO_UDP, bb, 0);
    } else {
        ((udphdr *)packet)->uh_sum = ip6_checksum(ip_hdr, IPPROTO_UDP, bb, bb.len);
    }
}



uint16_t Udp::getsport() const{
    return ntohs(udp_hdr.uh_sport);
}

uint16_t Udp::getdport() const{
    return ntohs(udp_hdr.uh_dport);
}


/**
 * 输出udp头
 */
void Udp::print() const{
    LOGD(DVPN, "UDP header:"
    "Src port: %d, "
    "Dst port: %d, "
    "Length: %d, "
    "Checksum: %d\n",

        ntohs(udp_hdr.uh_sport),
        ntohs(udp_hdr.uh_dport),
        ntohs(udp_hdr.uh_ulen),
        ntohs(udp_hdr.uh_sum));
}

size_t Ip::gethdrlen() const {
    switch(type){
    case IPPROTO_ICMP:
        return hdrlen + sizeof(icmphdr);
    case IPPROTO_ICMPV6:
        return hdrlen + sizeof(icmp6_hdr);
    case IPPROTO_TCP:
        return hdrlen + sizeof(tcphdr) + (tcp ? tcp->tcpoptlen : 0);
    case IPPROTO_UDP:
        return hdrlen + sizeof(udphdr);
    default:
        return hdrlen;
    }
}

uint8_t Ip::gettype() const {
    return type;
}

bool Ip::isValid() const {
    if(!valid){
        return false;
    }
    switch(type){
    case IPPROTO_ICMP:
        return icmp && icmp->valid;
    case IPPROTO_ICMPV6:
        return icmp6 && icmp6->valid;
    case IPPROTO_TCP:
        return tcp && tcp->valid;
    case IPPROTO_UDP:
        return udp && udp->valid;
    default:
        return false;
    }
}

void Ip::dump() const{
    print();
    switch (type) {
    case IPPROTO_ICMP:
        icmp->print();
        break;
    case IPPROTO_ICMPV6:
        icmp6->print();
        break;
    case IPPROTO_TCP:
        tcp->print();
        break;
    case IPPROTO_UDP:
        udp->print();
        break;
    default:
        break;
    }
}

Ip::~Ip() {
    switch(type){
    case IPPROTO_TCP:
        delete tcp;
        break;
    case IPPROTO_UDP:
        delete udp;
        break;
    case IPPROTO_ICMP:
        delete icmp;
        break;
    case IPPROTO_ICMPV6:
        delete icmp6;
        break;
    default:
        break;
    }
}

std::shared_ptr<Ip> MakeIp(std::shared_ptr<const Ip> ip) {
    std::shared_ptr<const Ip4> ip4 = std::dynamic_pointer_cast<const Ip4>(ip);
    if(ip4) {
        return std::shared_ptr<Ip>(new Ip4(ip4.get()));
    }
    std::shared_ptr<const Ip6> ip6 = std::dynamic_pointer_cast<const Ip6>(ip);
    if(ip6) {
        return std::shared_ptr<Ip>(new Ip6(ip6.get()));
    }
    return nullptr;
}

std::shared_ptr<Ip> MakeIp(const void* packet, size_t len) {
    const ip* hdr = (const ip*)packet;
    Ip* ip = nullptr;
    if(hdr->ip_v == IPVERSION){
        ip = new Ip4((const char*)packet, len);
    }else if(hdr->ip_v == 6){
        ip = new Ip6((const char*)packet, len);
    }else {
        LOGE("Invalid IP version: %u\n", hdr->ip_v);
        return nullptr;
    }
    if(!ip->isValid()){
        delete ip;
        return nullptr;
    }
    return std::shared_ptr<Ip>(ip);
}

std::shared_ptr<Ip> MakeIp(uint8_t type, const sockaddr_storage* src, const sockaddr_storage* dst) {
    if(src->ss_family == AF_INET){
        return std::shared_ptr<Ip4>(new Ip4(type, src, dst));
    }
    if(src->ss_family == AF_INET6){
        return std::shared_ptr<Ip6>(new Ip6(type, src, dst));
    }
    LOGE("Invalid sa_family: %u\n", src->ss_family);
    return nullptr;
}


Ip4::Ip4(const Ip4 *ip4) {
    memcpy(&hdr, &ip4->hdr, sizeof(struct ip));
    type = ip4->type;
    hdrlen = ip4->hdrlen;
    valid = ip4->valid;
    switch(type){
    case IPPROTO_ICMP:
        icmp = new Icmp(ip4->icmp);
        break;
    case IPPROTO_TCP:
        tcp = new Tcp(ip4->tcp);
        break;
    case IPPROTO_UDP:
        udp = new Udp(ip4->udp);
        break;
    default:
        valid = false;
        break;
    }
}

/**
 * 解析packet，不能带L2的头，ip头+tcp/udp头+data
 */
Ip4::Ip4(const char *packet, size_t len){
    if(len < sizeof(struct ip)){
        LOGE("Invalid IP header length: %zu bytes\n", len);
        valid = false;
        return;
    }
    /* define/compute ip header offset */
    memcpy(&hdr, packet, sizeof(struct ip));
    hdrlen = hdr.ip_hl * 4;
    if (hdrlen < 20) {
        LOGE("Invalid IP header length: %u bytes\n", hdrlen);
        valid = false;
        return;
    }
    type = hdr.ip_p;
    if(hdr.ip_off & IP_MF) {
        LOGE("ip fragment not implement now\n");
        valid = false;
        return;
    }

    /* determine protocol */
    switch (type) {
    case IPPROTO_ICMP:
        icmp = new Icmp(packet+hdrlen, len-hdrlen);
        break;
    case IPPROTO_TCP:
        tcp = new Tcp(packet+hdrlen, len-hdrlen);
        break;
    case IPPROTO_UDP:
        udp = new Udp(packet+hdrlen, len-hdrlen);
        break;
    default:
        LOGD(DVPN, "IP(%u) packet size: %u, ip hrdlen: %u.\n", type, ntohs(hdr.ip_len), hdrlen);
        break;
    }
}


Ip4::Ip4(uint8_t type, uint16_t sport, uint16_t dport){
    memset(&hdr, 0, sizeof(hdr));
    hdr.ip_v = 4;
    hdr.ip_hl = 5;
    hdr.ip_tos = 0;
    hdr.ip_len = 0;
    hdr.ip_id = htons(0); /* kernel will fill with random value if 0 */
    hdr.ip_off = htons(IP_DF);
    hdr.ip_ttl = 64;
    hdr.ip_p = type;
    hdr.ip_sum = 0;
    this->type = type;
    this->hdrlen = sizeof(ip);
    switch(type){
    case IPPROTO_ICMP:
        icmp = new Icmp();
        hdr.ip_len = sizeof(ip) + sizeof(icmphdr);
        break;
    case IPPROTO_TCP:
        tcp = new Tcp(sport, dport);
        hdr.ip_len = sizeof(ip) + sizeof(tcphdr);
        break;
    case IPPROTO_UDP:
        udp = new Udp(sport, dport);
        hdr.ip_len = sizeof(ip) + sizeof(udphdr);
        break;
    default:
        valid = false;
    }
}

Ip4::Ip4(uint8_t type, const in_addr* src, uint16_t sport, const in_addr* dst, uint16_t dport):
        Ip4(type, sport, dport) {
    hdr.ip_src = *src;
    hdr.ip_dst = *dst;
}

Ip4::Ip4(uint8_t type, const sockaddr_storage* src, const sockaddr_storage* dst):
        Ip4(type, &((sockaddr_in*)src)->sin_addr, ntohs(((sockaddr_in*)src)->sin_port),
            &((sockaddr_in*)dst)->sin_addr, ntohs(((sockaddr_in*)dst)->sin_port))
{
}

void Ip4::build_packet(Buffer& bb){
    switch(type){
    case IPPROTO_ICMP:
        icmp->build_packet(bb);
        break;
    case IPPROTO_TCP:
        tcp->build_packet(&hdr, bb);
        break;
    case IPPROTO_UDP:
        udp->build_packet(&hdr, bb);
        break;
    }
    bb.reserve(-(int) sizeof(ip));
    char* packet = (char *)bb.mutable_data();
    hdr.ip_id = random() & 0xfffff;
    hdr.ip_len = htons(bb.len);
    hdr.ip_sum = 0;
    memcpy(packet, &hdr, sizeof(ip));

    ((ip*)packet)->ip_sum = htons(checksum16((uint8_t*)packet, sizeof(struct ip)));
}


sockaddr_storage Ip4::getsrc() const {
    sockaddr_storage  addr_;
    memset(&addr_, 0, sizeof(addr_));
    sockaddr_in* addr = (sockaddr_in*)&addr_;
    addr->sin_family = AF_INET;
    addr->sin_addr = hdr.ip_src;
    addr->sin_port = htons(getsport());
    return addr_;
}

uint16_t Ip4::getsport() const {
    switch(type) {
    case IPPROTO_ICMP:
        return icmp->getid();
    case IPPROTO_TCP:
        return tcp->getsport();
    case IPPROTO_UDP:
        return udp->getsport();
    }
    return 0;
}

sockaddr_storage Ip4::getdst() const {
    sockaddr_storage  addr_;
    memset(&addr_, 0, sizeof(addr_));
    sockaddr_in* addr = (sockaddr_in*)&addr_;
    addr->sin_family = AF_INET;
    addr->sin_addr = hdr.ip_dst;
    addr->sin_port = htons(getdport());
    return addr_;
}

uint16_t Ip4::getdport() const {
    switch(type) {
    case IPPROTO_ICMP:
        return icmp->getid();
    case IPPROTO_TCP:
        return tcp->getdport();
    case IPPROTO_UDP:
        return udp->getdport();
    }
    return 0;
}


/**
 * 输出ip头
 */
void Ip4::print() const{
    char sip[INET_ADDRSTRLEN];
    char dip[INET_ADDRSTRLEN];
    LOGD(DVPN,"IP header: "
              "From: %s, "
              "To: %s, "
              "Version: %d, "
              "Length: %d, "
              "Tos: %d, "
              "Totol length: %d, "
              "Pid: %d, "
              "TTL: %d, "
              "Proto: %d, "
              "Checksum: %d\n",
         inet_ntop(AF_INET, &hdr.ip_src, sip, sizeof(sip)),
         inet_ntop(AF_INET, &hdr.ip_dst, dip, sizeof(dip)),
         hdr.ip_v,
         hdr.ip_hl * 4 ,
         hdr.ip_tos,
         ntohs(hdr.ip_len),
         ntohs(hdr.ip_id),
         hdr.ip_ttl,
         hdr.ip_p,
         ntohs(hdr.ip_sum));
}

Ip6::Ip6(const char* packet, size_t len) {
    if(len < sizeof(struct ip6_hdr)){
        LOGE("Invalid IP6 header length: %zu bytes\n", len);
        valid = false;
        return;
    }
    /* define/compute ip header offset */
    memcpy(&hdr, packet, sizeof(struct ip6_hdr));
    type = hdr.ip6_nxt;
    ip6_ext* ext_hdr = (ip6_ext*)(packet+sizeof(ip6_hdr));
    while((const char*)ext_hdr - packet < (long)len){
        switch(type){
        case IPPROTO_ICMPV6:
            hdrlen = (const char*)ext_hdr - packet;
            icmp6 = new Icmp6((const char*)ext_hdr, packet+len-(char*)ext_hdr);
            return;
        case IPPROTO_TCP:
            hdrlen = (const char*)ext_hdr - packet;
            tcp = new Tcp((const char*)ext_hdr, packet+len-(char*)ext_hdr);
            return;
        case IPPROTO_UDP:
            hdrlen = (const char*)ext_hdr - packet;
            udp = new Udp((const char*)ext_hdr, packet+len-(char*)ext_hdr);
            return;
        case IPPROTO_FRAGMENT:
            LOGE("ip fragment not implement now\n");
            valid = false;
            return;
        default:
            break;
        }
        //ext header needs at least 2 bytes: nxt + hdr_len
        if((const char*)ext_hdr + 2 - packet > (long)len){
            break;
        }
        type = ext_hdr->ip6e_nxt;
        ext_hdr = (ip6_ext*)((char*)(ext_hdr + 1)+ext_hdr->ip6e_len);
    }
    //L4 header not found within the packet
    valid = false;
}

Ip6::Ip6(const Ip6 *ip6) {
    memcpy(&hdr, &ip6->hdr, sizeof(hdr));
    type = ip6->type;
    hdrlen = ip6->hdrlen;
    valid = ip6->valid;
    switch(type){
    case IPPROTO_ICMPV6:
        icmp6 = new Icmp6(ip6->icmp6);
        break;
    case IPPROTO_TCP:
        tcp = new Tcp(ip6->tcp);
        break;
    case IPPROTO_UDP:
        udp = new Udp(ip6->udp);
        break;
    default:
        valid = false;
    }
}

Ip6::Ip6(uint8_t type, uint16_t sport, uint16_t dport) {
    memset(&hdr, 0, sizeof(hdr));
    hdr.ip6_vfc = 0x60;
    hdr.ip6_nxt = type;
    hdr.ip6_hlim = 64;
    this->type = type;
    this->hdrlen = sizeof(ip6_hdr);
    switch(type){
    case IPPROTO_ICMPV6:
        icmp6 = new Icmp6();
        hdr.ip6_plen = htons(sizeof(icmp6_hdr));
        break;
    case IPPROTO_TCP:
        tcp = new Tcp(sport, dport);
        hdr.ip6_plen = htons(sizeof(tcphdr));
        break;
    case IPPROTO_UDP:
        udp = new Udp(sport, dport);
        hdr.ip6_plen = htons(sizeof(udphdr));
        break;
    default:
        valid = false;
    }
}

Ip6::Ip6(uint8_t type, const in6_addr* src, uint16_t sport, const in6_addr* dst, uint16_t dport):
        Ip6(type, sport, dport) {
    hdr.ip6_src = *src;
    hdr.ip6_dst = *dst;
}


Ip6::Ip6(uint8_t type, const sockaddr_storage* src,  const sockaddr_storage* dst):
        Ip6(type, &((sockaddr_in6*)src)->sin6_addr, ntohs(((sockaddr_in6*)src)->sin6_port),
            &((sockaddr_in6*)dst)->sin6_addr, ntohs(((sockaddr_in6*)dst)->sin6_port))
{
}

sockaddr_storage Ip6::getdst() const {
    sockaddr_storage  addr_;
    memset(&addr_, 0, sizeof(addr_));
    sockaddr_in6* addr = (sockaddr_in6*)&addr_;
    addr->sin6_family = AF_INET6;
    addr->sin6_addr = hdr.ip6_dst;
    addr->sin6_port = htons(getdport());
    return addr_;
}

uint16_t Ip6::getdport() const {
    switch(type){
    case IPPROTO_ICMPV6:
        return icmp6->getid();
    case IPPROTO_TCP:
        return tcp->getdport();
    case IPPROTO_UDP:
        return udp->getdport();
    }
    return 0;
}

sockaddr_storage Ip6::getsrc() const {
    sockaddr_storage  addr_;
    memset(&addr_, 0, sizeof(addr_));
    sockaddr_in6* addr = (sockaddr_in6*)&addr_;
    addr->sin6_family = AF_INET6;
    addr->sin6_addr = hdr.ip6_src;
    addr->sin6_port = htons(getsport());
    return addr_;
}

uint16_t Ip6::getsport() const {
    switch(type){
    case IPPROTO_ICMPV6:
        return icmp6->getid();
    case IPPROTO_TCP:
        return tcp->getsport();
    case IPPROTO_UDP:
        return udp->getsport();
    }
    return 0;
}

void Ip6::print() const {
    char sip[INET6_ADDRSTRLEN];
    char dip[INET6_ADDRSTRLEN];
    LOGD(DVPN,"IP header: "
              "From: %s, "
              "To: %s, "
              "Version: %d, "
              "TC: %d, "
              "Flow: %d, "
              "payload length: %d, "
              "type: %d, "
              "TTL: %d\n",
         inet_ntop(AF_INET6, &hdr.ip6_src, sip, sizeof(sip)),
         inet_ntop(AF_INET6, &hdr.ip6_dst, dip, sizeof(dip)),
         hdr.ip6_vfc >> 4,
         (ntohl(hdr.ip6_flow) >> 20) & 0xff,
         ntohl(hdr.ip6_flow) & 0xfffff,
         ntohs(hdr.ip6_plen),
         type,
         hdr.ip6_hlim);
}


void Ip6::build_packet(Buffer& bb) {
    switch(type){
    case IPPROTO_ICMPV6:
        icmp6->build_packet(&hdr, bb);
        break;
    case IPPROTO_TCP:
        tcp->build_packet(&hdr, bb);
        break;
    case IPPROTO_UDP:
        udp->build_packet(&hdr, bb);
        break;
    }
    size_t len = bb.len;
    bb.reserve(-(int) sizeof(ip6_hdr));
    char* packet = (char *)bb.mutable_data();
    hdr.ip6_plen = htons(len);
    memcpy(packet, &hdr, sizeof(ip6_hdr));
}

