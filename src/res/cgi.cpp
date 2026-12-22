#include "cgi.h"
#include "req/requester.h"
#include "prot/netio.h"
#include "prot/memio.h"
#include "misc/net.h"
#include "misc/strategy.h"
#include "misc/util.h"
#include "hook/hook.h"
#include "misc/config.h"
#include "req/cli.h"

#include <stdlib.h>
#include <string.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/resource.h>
#if defined(__linux__)
#include <sys/syscall.h>
#endif
#include <errno.h>
#include <assert.h>
#include <sys/uio.h>
#include <poll.h>
#include <time.h>
#if defined(__APPLE__)
#include <crt_externs.h>
#include <mach-o/dyld.h>
#include <limits.h>
#else
extern char** environ;
#endif


using std::string;
static std::map<std::string, Cgi*> cgimap;

#define CGI_RETURN_DLOPEN_FAILED       1
#define CGI_RETURN_DLSYM_FAILED        2


struct CGI_NVLenPair{
    uint16_t nameLength;
    uint16_t valueLength;
}__attribute__((packed));

static char *cgi_addnv(char *p, char *end, const string &name, const string &value) {
    if(name.size() > 0xffff || value.size() > 0xffff){
        // 长度字段是 uint16，超长会截断成错误的数据
        LOGE("cgi nv too long: %s\n", name.c_str());
        return nullptr;
    }
    size_t need = sizeof(CGI_NVLenPair) + name.size() + value.size();
    if((size_t)(end - p) < need){
        LOGE("cgi nv no space: need %zd, left %zd\n", need, (size_t)(end - p));
        return nullptr;
    }
    CGI_NVLenPair *cgi_pairs = (CGI_NVLenPair *) p;
    cgi_pairs->nameLength = htons(name.size());
    cgi_pairs->valueLength = htons(value.size());
    p = (char *)(cgi_pairs +1);
    memcpy(p, name.c_str(), name.size());
    p += name.size();
    memcpy(p, value.c_str(), value.size());
    return p + value.size();
}

static const char *cgi_getnv(const char* p, string& name, string& value) {
    CGI_NVLenPair *cgi_pairs = (CGI_NVLenPair *)p;
    uint32_t name_len = ntohs(cgi_pairs->nameLength);
    uint32_t value_len = ntohs(cgi_pairs->valueLength);
    p = (const char *)(cgi_pairs + 1);
    name = string(p, name_len);
    p += name_len;
    value = string(p, value_len);
    return p + value_len;
}

static HeaderMap decode(const unsigned char *s, size_t len) {
    HeaderMap headers;
    const char* p = (const char*)s;
    while(uint32_t(p - (const char*)s) < len){
        string name, value;
        p = cgi_getnv((const char*)p, name, value);
        headers.insert(std::make_pair(name, value));
    }
    return headers;
}

std::shared_ptr<HttpReqHeader> UnpackCgiReq(const void *header, size_t len) {
    auto headers = decode((const unsigned char*)header, len);
    if(headers.empty()){
        return nullptr;
    }
    if(!headers.count(":method")){
        LOGE("wrong frame http request, no method\n");
        return nullptr;
    }
    return HttpReqHeader::create(std::move(headers));
}

std::shared_ptr<HttpResHeader> UnpackCgiRes(const void *header, size_t len) {
    auto headers = decode((const unsigned char*)header, len);
    if(headers.empty()){
        return nullptr;
    }
    if(!headers.count(":status")){
        LOGE("wrong frame http response, no status\n");
        return nullptr;
    }
    return std::make_shared<HttpResHeader>(std::move(headers));
}

size_t PackCgiReq(std::shared_ptr<const HttpReqHeader> req, void *data, size_t len) {
    char* p = (char*)data;
    char* const end = p + len;
    for(const auto& i : req->Normalize()){
        p = cgi_addnv(p, end, i.first, i.second);
        if(p == nullptr){
            return 0;
        }
    }
    return p - (char*)data;
}

size_t PackCgiRes(std::shared_ptr<const HttpResHeader> res, void *data, size_t len) {
    char *p = (char *)data;
    char* const end = p + len;
    for(const auto& i : res->Normalize()){
        p = cgi_addnv(p, end, i.first, i.second);
        if(p == nullptr){
            return 0;
        }
    }
    return p - (char*)data;
}

constexpr int kCgiServerFd = 3;
constexpr int kCgiCliFd = 4;

static char** get_environ() {
#if defined(__APPLE__)
    char*** ep = _NSGetEnviron();
    return ep != nullptr ? *ep : nullptr;
#else
    return environ;
#endif
}

static void close_fds_from(int min_fd) {
#if defined(__linux__) && !defined(__ANDROID__) && defined(__NR_close_range)
    if (syscall(__NR_close_range, static_cast<unsigned int>(min_fd), ~0U, 0U) == 0) {
        return;
    }
#endif
    struct rlimit limits{};
    int max_fd = 65536;
    if (getrlimit(RLIMIT_NOFILE, &limits) == 0 && limits.rlim_cur != RLIM_INFINITY) {
        max_fd = MIN(limits.rlim_cur, 65536);
    }
    for (int fd = min_fd; fd < max_fd; ++fd) {
        close(fd);
    }
}

[[noreturn]] void run_cgi_runner(int argc, char** argv) {
    if (argc < 4 || argv[2][0] == '\0') {
        LOGE("[CGI] runner invalid arguments\n");
        _exit(1);
    }

    // change_process_name() 会清空 argv 内存，先拷贝需要跨生命周期保存的字符串
    std::string so_path = argv[2];
    uint64_t debug_mask = strtoull(argv[3], nullptr, 16);
    const char* daemon_env = getenv("SPROXY_DAEMON_MODE");
    opt.daemon_mode = (daemon_env != nullptr && atoi(daemon_env) != 0);

    for (int i = 0; debug[i].name != nullptr && i < 64; ++i) {
        debug[i].enabled = ((debug_mask & (1ULL << i)) != 0);
    }

#ifndef __ANDROID__
    if (opt.daemon_mode) {
        openlog("sproxy", LOG_PID | LOG_PERROR, LOG_LOCAL0);
    }
#endif
    srandom(static_cast<unsigned int>(time(nullptr)));
    setvbuf(stdout, nullptr, _IOLBF, BUFSIZ);

    int sndbuf = BUF_LEN * 2;
    if (setsockopt(kCgiServerFd, SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf)) < 0) {
        LOGE("set sndbuf:%s\n", strerror(errno));
    }

    sigset_t empty_mask;
    sigemptyset(&empty_mask);
    sigprocmask(SIG_SETMASK, &empty_mask, nullptr);
    signal(SIGPIPE, SIG_DFL);
    signal(SIGCHLD, SIG_DFL);
    signal(SIGTERM, SIG_DFL);
    signal(SIGINT, SIG_DFL);
    signal(SIGHUP, SIG_DFL);
    signal(SIGUSR1, SIG_IGN);

    void* handle = dlopen(so_path.c_str(), RTLD_NOW);
    if (handle == nullptr) {
        LOGE("[CGI] %s dlopen failed: %s\n", so_path.c_str(), dlerror());
        _exit(-CGI_RETURN_DLOPEN_FAILED);
    }
    LOGD(DFILE, "<cgi> dlopen: %s\n", so_path.c_str());

    cgifunc* func = reinterpret_cast<cgifunc*>(dlsym(handle, "cgimain"));
    if (func == nullptr) {
        LOGE("[CGI] %s dlsym failed: %s\n", so_path.c_str(), dlerror());
        _exit(-CGI_RETURN_DLSYM_FAILED);
    }

    std::string proc_name = basename(so_path.c_str());
    change_process_name(proc_name.c_str());
    LOGD(DFILE, "<cgi> [%s] jump to cgi main\n", proc_name.c_str());
    _exit(func(kCgiServerFd, kCgiCliFd, proc_name.c_str()));
}

Cgi::Cgi(const char* fname, int svs[2], int cvs[2]) {
    snprintf(filename, sizeof(filename), "%s", fname);
    new Cli(cvs[0], nullptr); //cvs[0] 由cli管理，不需要close
    // fork前准备好exec参数与环境，避免在子进程中进行堆分配
    uint64_t debug_mask = 0;
    for (int i = 0; debug[i].name != nullptr && i < 64; ++i) {
        debug_mask |= ((uint64_t)debug[i].enabled << i);
    }
    char debug_hex[32] = {0};
    snprintf(debug_hex, sizeof(debug_hex), "%" PRIx64, debug_mask);

    char* exec_argv[] = {
        const_cast<char*>("sproxy"),
        const_cast<char*>("--cgi-runner"),
        filename,
        debug_hex,
        nullptr,
    };


#if defined(__APPLE__)
    char self_exe[PATH_MAX] = {0};
    uint32_t exe_size = sizeof(self_exe);
    if (_NSGetExecutablePath(self_exe, &exe_size) != 0) {
        snprintf(self_exe, sizeof(self_exe), "%s", PREFIX "/bin/sproxy");
    }
#endif
    pid = fork();
    if (pid == 0) { // 子进程: 通过 exec self 释放父进程地址空间与页表
        close(svs[0]);
        close(cvs[0]);
        int sfd = svs[1];
        int cfd = cvs[1];
        if (cfd == kCgiServerFd) {
            cfd = fcntl(cfd, F_DUPFD, 5);
            if (cfd < 0) {
                _exit(127);
            }
        }
        if (sfd != kCgiServerFd && dup2(sfd, kCgiServerFd) < 0) {
            _exit(127);
        }
        if (cfd != kCgiCliFd && dup2(cfd, kCgiCliFd) < 0) {
            _exit(127);
        }
        if (fcntl(kCgiServerFd, F_SETFD, 0) < 0 || fcntl(kCgiCliFd, F_SETFD, 0) < 0) {
            _exit(127);
        }
        close_fds_from(5);
#if defined(__linux__)
        execve("/proc/self/exe", exec_argv, get_environ());
#elif defined(__APPLE__)
        execve(self_exe, exec_argv, get_environ());
#endif
        execve(PREFIX "/bin/sproxy", exec_argv, get_environ());
        _exit(127);
    }
    if (pid < 0) {
        LOGE("[CGI] %s fork failed: %s\n", fname, strerror(errno));
    }
    // 父进程
    close(svs[1]);   // 关闭管道的子进程端
    close(cvs[1]);
    /* 现在可在fd[0]中读写数据 */
    cb = IRWerCallback::create()->onError( [this](int ret, int code){
        LOGE("[CGI] %s error: %d/%d\n", basename(filename), ret, code);
        deleteLater(ret);
    })->onRead([this](Buffer&& bb){
        return readHE(std::move(bb));
    });
    rwer = std::make_shared<StreamRWer>(svs[0], nullptr, cb);
    cgimap[filename] = this;
}

void Cgi::evictMe(){
    if(cgimap.count(filename) == 0 || cgimap[filename] != this){
        return;
    }
    cgimap.erase(filename);
}

void Cgi::Clean(uint32_t id, CgiStatus& status) {
    assert(id == status.req->request_id);
    status.rw->SetCallback(nullptr);
    status.rw->Close();
    status.rw = nullptr;
    statusmap.erase(id);
    LOGD(DFILE, "<cgi> [%s] %" PRIu32" cleaned\n", basename(filename), id);
    rwer->addEvents(RW_EVENT::READ);
}

Cgi::~Cgi() {
    auto statusmapCopy = statusmap;
    for(auto i: statusmapCopy) {
        Clean(i.first, i.second);
    }
    statusmap.clear();
}

size_t Cgi::readHE(Buffer&& bb) {
    HOOK_BPF(this, statusmap, bb);
    if(bb.len == 0){
        LOGE("[CGI] %s closed pipe\n", basename(filename));
        deleteLater(PROTOCOL_ERR);
        return 0;
    }
    size_t left = bb.len;
    const char* data = (const char*)bb.data();
    while(left >= sizeof(CGI_Header)) {
        const CGI_Header *header = (const CGI_Header *)data;
        size_t size = ntohs(header->contentLength) + sizeof(CGI_Header);
        if(left < size){
            return bb.len - left;
        }
        uint32_t id = ntohl(header->requestId);
        bool consumed = false;
        if(statusmap.count(id)) {
            CgiStatus& status = statusmap[id];
            switch (header->type) {
            case CGI_RESPONSE:
                consumed = HandleRes(header, status);
                break;
            case CGI_DATA:
                consumed = HandleData(header, status);
                break;
            case CGI_ERROR:
                consumed = HandleError(header, status);
                break;
            default:
                LOGE("[CGI] %s unknown type: %d\n", basename(filename), header->type);
                consumed = true;
                break;
            }
        }else{
            LOGE("[CGI] %s unknown id: %d, type:%d, size: %zd/%zd\n",
                 basename(filename), id, header->type, size, left);
            consumed = true;
        }
        if(!consumed){
            return bb.len - left;
        }
        left -= size;
        data += size;
    }
    return bb.len - left;
}

bool Cgi::HandleRes(const CGI_Header *cheader, CgiStatus& status){
    uint32_t len = ntohs(cheader->contentLength);
    std::shared_ptr<HttpResHeader> header = UnpackCgiRes(cheader->data, len);
    header->request_id = ntohl(cheader->requestId);

    LOGD(DFILE, "<cgi> [%s] res %" PRIu64 ": %s\n", basename(filename), header->request_id, header->status);
    if (!header->no_body() && !header->has("content-length")) {
        header->set("transfer-encoding", "chunked");
    }
    status.rw->SendHeader(header);
    return true;
}


static void cgi_error(CGI_Header* header, uint32_t id, uint8_t flag){
    header->type = CGI_ERROR;
    header->flag = flag;
    header->contentLength = 0;
    header->requestId = htonl(id);
}

bool Cgi::HandleData(const CGI_Header* header, CgiStatus& status){
    HOOK_BPF(this, statusmap, header);
    int len = status.rw->cap(0);
    size_t size = ntohs(header->contentLength);
    if (len < (int)size) {
        LOGD(DFILE, "<cgi> [%s] handle %d write buff is not enough(%zu/%d)\n",
             basename(filename), htonl(header->requestId), size, len);
        rwer->delEvents(RW_EVENT::READ);
        return false;
    }
    uint32_t id = ntohl(header->requestId);
    LOGD(DFILE, "<cgi> [%s] handle %d data %zu\n", basename(filename), (int)id, size);
    if(size > 0) {
        status.rw->Send({header->data, size, id});
    }
    if (header->flag & CGI_FLAG_END) {
        status.rw->Send(Buffer{nullptr, (uint64_t)id});
        Clean(id, status);
    }
    return true;
}

bool Cgi::HandleError(const CGI_Header* header, CgiStatus& status){
    uint32_t id = ntohl(header->requestId);
    LOG("[CGI] %s %" PRIu32 " error with %d\n", basename(filename), id, header->flag);
    if(header->flag & CGI_FLAG_ABORT){
        Clean(id, status);
    }
    return true;
}

void Cgi::deleteLater(uint32_t errcode){
    evictMe();
    return Server::deleteLater(errcode);
}

void Cgi::request(std::shared_ptr<HttpReqHeader> req, std::shared_ptr<MemRWer> rw) {
    uint32_t id = req->request_id;
    LOGD(DFILE, "<cgi> [%s] new request: %" PRIu32 "\n", basename(filename), id);

    req->set("X-Real-IP", rw->getSrc().hostname);
    req->set("X-Authorized", checkauth(rw->getSrc().hostname, req));

    Buffer buff{BUF_LEN, id};
    CGI_Header* const header = (CGI_Header *)buff.mutable_data();
    header->type = CGI_REQUEST;
    header->flag = 0;
    header->requestId = htonl(req->request_id);
    size_t content_len = PackCgiReq(req, header->data, BUF_LEN - sizeof(CGI_Header));
    if(content_len == 0){
        LOGE("[CGI] %s pack request failed, header too long\n", basename(filename));
        return response(rw, HttpResHeader::create(S431, sizeof(S431), id), "");
    }
    header->contentLength = htons(content_len);
    buff.truncate(sizeof(CGI_Header) + content_len);
    rwer->Send(std::move(buff));
    auto _cb = IRWerCallback::create()->onRead([this, id](Buffer&& bb)->size_t {
        LOGD(DFILE, "<cgi> [%s] stream %" PRIu32 " recv: %zd\n", basename(filename), id, bb.len);
        assert(statusmap.count(id));
        bb.id = id;
        size_t size = bb.len > CGI_LEN_MAX ? CGI_LEN_MAX : bb.len;
        bb.truncate(size);
        bb.reserve(-(char) sizeof(CGI_Header));
        CGI_Header *header = (CGI_Header *)bb.mutable_data();
        header->type = CGI_DATA;
        header->flag = size ? 0: CGI_FLAG_END;
        header->requestId = htonl(bb.id);
        header->contentLength = htons(size);
        rwer->Send(std::move(bb));
        return size;
    })->onWrite([this, id](uint64_t){
        rwer->Unblock(id);
    })->onError([this, id](int, int){
        if(statusmap.count(id) == 0) {
            LOGE("[CGI] %s stream %" PRIu32 " finished, not found\n", basename(filename), id);
            return;
        }
        LOGD(DFILE, "<cgi> [%s] stream %" PRIu32" finished\n", basename(filename), id);
        statusmap.erase(id);
        Buffer buff{sizeof(CGI_Header), id};
        CGI_Header *header = (CGI_Header *)buff.mutable_data();
        cgi_error(header, id, CGI_FLAG_ABORT);
        buff.truncate(sizeof(CGI_Header));
        rwer->Send(std::move(buff));
        rwer->addEvents(RW_EVENT::READ);
    });
    statusmap[id] = CgiStatus{
        req,
        rw,
        _cb,
    };
    rw->SetCallback(_cb);
}

void Cgi::dump_stat(Dumper dp, void* param){
    dp(param, "Cgi %p [%d] %s\n", this, pid, filename);
    for(const auto& i: statusmap){
        dp(param, "  [%" PRIu32"]: %s %s\n",
           i.first,
           i.second.req->method,
           i.second.req->geturl().c_str());
    }
    rwer->dump_status(dp, param);
}

void Cgi::dump_usage(Dumper dp, void *param) {
    size_t res_usage  = 0;
    for(const auto& i: statusmap) {
        res_usage += sizeof(i.first) + sizeof(i.second);
        if(i.second.rw) {
            res_usage += i.second.rw->mem_usage();
        }
    }
    dp(param, "Cgi %p: %zd, resmap: %zd, rwer: %zd\n",
       this, sizeof(*this),
       res_usage, rwer->mem_usage());
}

void getcgi(std::shared_ptr<HttpReqHeader> req, const char* filename, std::shared_ptr<MemRWer> rw){
    if(cgimap.count(filename)) {
        return cgimap[filename]->request(req, rw);
    }
    int svs[2] = {-1, -1};
    int cvs[2] = {-1, -1};
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, svs)) {  // 创建管道
        LOGE("[CGI] %s create server socketpair failed: %s\n", filename, strerror(errno));
        goto err;
    }
    if(socketpair(AF_UNIX, SOCK_STREAM, 0, cvs)) {
        LOGE("[CGI] %s create cli socketpair failed: %s\n", filename, strerror(errno));
        goto err;
    }
    return (new Cgi(filename, svs, cvs))->request(req, rw);
err:
    if(svs[0] >= 0){
        close(svs[0]);
        close(svs[1]);
    }
    if(cvs[0] >= 0){
        close(cvs[0]);
        close(cvs[1]);
    }
    response(rw, HttpResHeader::create(S500, sizeof(S500), req->request_id), "[[create socket error]]");
}


void flushcgi() {
    for(const auto& i:cgimap) {
        i.second->deleteLater(PEER_LOST_ERR);
    }
}

int cgi_response(int fd, SpinLock& l, std::shared_ptr<const HttpResHeader> res) {
    CGI_Header* const header = (CGI_Header *)malloc(BUF_LEN);
    header->type = CGI_RESPONSE;
    header->flag = 0;
    header->requestId = htonl(res->request_id);
    size_t content_len = PackCgiRes(res, header->data, BUF_LEN - sizeof(CGI_Header));
    if(content_len == 0){
        LOGE("pack cgi response failed, header too long\n");
        free(header);
        return -1;
    }
    header->contentLength = htons(content_len);
    size_t cap = GetCapSize(fd);
    size_t len = sizeof(CGI_Header) + content_len;
    while(true){
        std::lock_guard<SpinLock> g(l);
        if(cap - GetBuffSize(fd) < len) {
            sched_yield();
            continue;
        }
        int ret = write(fd, header, len);
        free(header);
        return ret;
    }
}


int cgi_send(int fd, SpinLock& l, uint32_t id, const void *buff, size_t len) {
    CGI_Header header;
    size_t left = len;
    iovec iov[2] = {
        {&header, sizeof(header)},
        {nullptr, 0}
    };
    size_t cap = GetCapSize(fd);
    do {
        size_t writelen = left > CGI_LEN_MAX ? CGI_LEN_MAX:left;
        header.type = CGI_DATA;
        header.flag = (len == 0)? CGI_FLAG_END:0;
        header.contentLength = htons(writelen);
        header.requestId = htonl(id);
        iov[1].iov_base = (void*)buff;
        iov[1].iov_len = writelen;
        std::lock_guard<SpinLock> g(l);
        if(cap - GetBuffSize(fd) < writelen + sizeof(header)) {
            LOGD(DFILE, "<cgi> send wait, cap: %zd, pending: %zd, require: %zd\n",
                cap, GetBuffSize(fd), writelen + sizeof(header));
            struct pollfd pfd{
                .fd = fd,
                .events = POLLOUT,
                .revents = 0,
            };
            poll(&pfd, 1, -1);
            continue;
        }
        int ret = writev(fd, iov, 2);
        if(ret <= 0) {
            return ret;
        }
        ret -= sizeof(header);
        left -= ret;
        buff = (char *)buff + ret;
    } while(left);
    return len;
}

int cgi_senderror(int fd, uint32_t id, uint8_t flag){
    char buff[sizeof(CGI_Header)];
    cgi_error((CGI_Header*)buff, id, flag);
    return write(fd, buff, sizeof(buff)) == (int)sizeof(buff) ? 0 : -1;
}
