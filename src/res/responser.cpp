#include "req/requester.h"
#include "misc/strategy.h"
#include "misc/util.h"
#include "misc/config.h"
#include "misc/cert_manager.h"
#include "misc/defer.h"
#include "misc/net.h"
#include "hook/hook.h"
#include "prot/memio.h"

#include "host.h"
#include "file.h"
#include "ping.h"
#include "uhost.h"
#include "rproxy2.h"
#include "mesh/manager.h"

#include <string.h>
#include <assert.h>
#include <unistd.h>
#include <sstream>
#include <cctype>
#include <random>


std::map<std::string, Responser*> responsers;
enum class CheckResult{
    Succeed,
    AuthFailed,
    LoopBack,
    NoPort,
};

static std::string identify = "HTTP/1.1 sproxy:" + std::to_string(std::mt19937_64(std::random_device{}())());

bool shouldNegotiate(const std::string& hostname, uint16_t port, const strategy* stra_){
    const auto& stra = stra_ ? *stra_ : getstrategy(hostname.c_str(), port);
    if (stra.s == Strategy::direct && stra.ext == NO_MITM) {
        //for vpn, only works with fakeip enabled
        return false;
    }
    if(opt.mitm_mode == Enable) {
        return true;
    }
    if(opt.mitm_mode == Auto && has_ca_cert() && (stra.s == Strategy::block || mayBeBlocked(hostname.c_str(), port))) {
        return true;
    }
    return false;
}

bool shouldNegotiate(std::shared_ptr<const HttpReqHeader> req, Requester* src){
    auto stra = getstrategy(req->Dest.hostname, req->Dest.port, req->path);
    if(shouldNegotiate(req->Dest.hostname, req->Dest.port, &stra)){
        return true;
    }
    if(stra.s == Strategy::local && req->getDport() == src->getDst().port) {
        return true;
    }
    return false;
}

//剥离ech迫使客户端回退明文SNI：MITM握手依赖明文SNI；proxy/forward的流量
//入隧道后ECH无隐私收益，而其路由依赖嗅探SNI恢复域名（无fakeip时CONNECT
//只带IP），ECH使嗅探结果不可信
bool shouldStripEch(const std::string& hostname, uint16_t port) {
    strategy stra = getstrategy(hostname.c_str(), port);
    if(stra.s == Strategy::proxy || stra.s == Strategy::forward) {
        return true;
    }
    return shouldNegotiate(hostname, port, &stra);
}

static CheckResult check_header(std::shared_ptr<const HttpReqHeader> req, const char* src_host){
    if (!checkauth(src_host, req)){
        return CheckResult::AuthFailed;
    }
    if(req->has("via") && strstr(req->get("via"), identify.c_str())){
        return CheckResult::LoopBack;
    }
    if(req->Dest.port == 0 && req->ismethod("CONNECT")){
        return CheckResult::NoPort;
    }

    return CheckResult::Succeed;
}

void response(std::shared_ptr<MemRWer> rw, std::shared_ptr<HttpResHeader> res, std::string_view body){
    res->set("Content-Length", body.size());
    if(!body.empty() && !res->has("Content-Type")) {
        res->set("Content-Type", "text/plain; charset=utf-8");
    }
    rw->SendHeader(res);
    if(!body.empty()) {
        rw->Send(Buffer{body.data(), body.size(), res->request_id});
    }
    rw->Send(Buffer{nullptr, res->request_id});
}

static std::string getBackend(std::shared_ptr<HttpReqHeader> req) {
    std::string backend = req->backend_name;
    if(backend == "local") {
        return "";
    }
    if(req->cr.user[0] == 0){
        return backend;
    }
    if(!checksecret(&req->cr) && !checkmesh(&req->cr) && !req->skip_authorize) {
        return backend;
    }
    if(req->cr.identifier[0]) {
        backend = req->cr.identifier;
    }

    return backend;
}

std::string encodeCredit(const struct Credit* credit) {
    char auth_plain[AUTHLIMIT * 3 + 3];
    char auth_encode[AUTHLIMIT * 5];
    if(credit->identifier[0]) {
        snprintf(auth_plain, sizeof(auth_plain), "%s+%s:%s", credit->user, credit->identifier, credit->pass);
    } else {
        snprintf(auth_plain, sizeof(auth_plain), "%s:%s", credit->user, credit->pass);
    }
    Base64Encode(auth_plain, strlen(auth_plain), auth_encode);
    return std::string{"Basic "} + std::string{auth_encode};
}

void distribute(std::shared_ptr<HttpReqHeader> req, std::shared_ptr<MemRWer> rw){
    HOOK_BPF(req, rw);
    defer([req] { req->tracker.emplace_back("distribute", getmtime()); });
    auto id = req->request_id;
    //std::shared_ptr<HttpRes> res;
    if(!req->Dest.hostname[0]){
        return response(rw, HttpResHeader::create(S400, sizeof(S400), id), "[[host not set]]\n");
    }
    if (!req->valid_method()) {
        return response(rw, HttpResHeader::create(S405, sizeof(S405), id), "[[unsupported method]]\n");
    }

    auto should_redirect_308 = [] (const std::shared_ptr<HttpReqHeader>& req, const std::shared_ptr<MemRWer>& rw) -> bool {
        if(!opt.redirect_http) {
            return false;
        }
        if(!opt.listen_list || !is_http_listen_port(rw->getDst().port)) {
            return false;
        }
        if(req->ismethod("CONNECT")) {
            return false;
        }
        if(isLocalAddr(rw->getSrc().hostname)) {
            return false;
        }
        return true;
    };
    if(should_redirect_308(req, rw)) {
        const struct BindInfo* ssl_info = nullptr;
        for(struct bind_list* n = opt.listen_list; n; n = n->next) {
            if(strcmp(n->info.protocol, "ssl") == 0 && !n->info.sni_mode) {
                ssl_info = &n->info;
                break;
            }
        }
        if(ssl_info) {
            auto reqh = HttpReqHeader(*req);
            strcpy(reqh.Dest.scheme, "https");
            reqh.Dest.port = ssl_info->port;

            auto resh = HttpResHeader::create(S308, sizeof(S308), id);
            resh->set("Location", reqh.geturl());
            return response(rw, resh, reqh.geturl().c_str());
        }
    }

    auto check_result = check_header(req, rw->getSrc().hostname);
    if(check_result == CheckResult::LoopBack)
        return response(rw, HttpResHeader::create(S508, sizeof(S508), id), "[[redirect back]]\n");
    if(check_result == CheckResult::NoPort)
        return response(rw, HttpResHeader::create(S400, sizeof(S400), id), "[[no port]]\n");

    strategy stra{Strategy::none, ""};
    std::string backend = getBackend(req);
    if(!backend.empty()){
        //裸名字解析优先级 alias > rproxy > mesh，mesh 目标以 mesh://ext 交给归一化统一处理。
        //cr 带出即凭据有效；skip_authorize 的来源（tproxy/rproxy 委托）本身已受信
        std::string target;
        if(getalias(backend, target)){
            stra = strategy{Strategy::proxy, target};
        }else if(rproxys.count(backend)){
            return distribute_rproxy(req, rw, backend);
        }else{
            stra = strategy{Strategy::proxy, MESH_SCHEME + backend};
        }
    }else{
        stra = getstrategy(req->Dest.hostname, req->Dest.port, req->path);
    }
    Destination dest{};
    std::string mesh_target;
    if(stra.s == Strategy::proxy) {
        if(stra.ext.empty() && strcasecmp(opt.Server.addr.scheme, "mesh") == 0) {
            mesh_target = opt.Server.addr.hostname;
        }else if(startwith(stra.ext.c_str(), MESH_SCHEME)) {
            mesh_target = stra.ext.substr(strlen(MESH_SCHEME));
        }
    }
    if(!mesh_target.empty()) {
        //mesh：裸名字（identifier/rproxy 委托）、策略、alias、默认 server 四种来源在此汇合。
        stra = MeshManager::Route(mesh_target, &dest);
        //{direct} 的 port==0 是自身名归一化的正常返回
        if(stra.s == Strategy::proxy && dest.addr.port == 0) {
            return response(rw, HttpResHeader::create(S502, sizeof(S502), id), stra.ext);
        }
        //via 为下一跳节点名（addrs 主机名即节点名）；direct 即本节点为出口。
        //none（未知目标）不在此日志，后续 404 兜底
        if(stra.s != Strategy::none) {
            LOGD(DMESH, "mesh dispatch: %s exit=%s via=%s\n", req->geturl().c_str(),
                 mesh_target.c_str(), stra.s == Strategy::proxy ? dest.addr.hostname : opt.mesh_name);
        }
    }
    if(stra.s == Strategy::none) {
        req->set(STRATEGY, getstrategystring(Strategy::none));
        return response(rw, HttpResHeader::create(S404, sizeof(S404), id),
                            "[[can't find backend]]\n");
    }
    if(stra.s == Strategy::local){
        if(!opt.restrict_local && !req->http_method() && !req->webdav_method()) {
            return response(rw, HttpResHeader::create(S405, sizeof(S405), id),
                                            "[[unsupported method]]\n");
        }
        if(!opt.restrict_local ||
            ((req->http_method() ||(req->webdav_method())) && (rw->getDst().port == 0 || req->getDport() == rw->getDst().port)))
        {
            req->set(STRATEGY, getstrategystring(Strategy::local));
            return File::getfile(req, rw, check_result == CheckResult::Succeed);
        }
        stra.s = Strategy::direct;
    }
    bool skip_auth = stra.s == Strategy::forward || (stra.s == Strategy::direct && stra.ext == PUBLIC);
    if(!skip_auth && check_result == CheckResult::AuthFailed) {
        if(!opt.mimic) {
            auto sheader = HttpResHeader::create(S407, sizeof(S407), id);
            sheader->set("Proxy-Authenticate", "Basic realm=\"Secure Area\"");
            return response(rw, sheader, "[[Authorization needed]]\n");
        } else if(req->ismethod("CONNECT")) {
            return response(rw, HttpResHeader::create(S405, sizeof(S405), id), "[[unsupported method]]\n");
        } else {
            return response(rw, HttpResHeader::create(S404, sizeof(S404), id), "[[host not found]]\n");
        }
    }
    req->set(STRATEGY, getstrategystring(stra.s));
    if(stra.s == Strategy::block){
        return response(rw, HttpResHeader::create(S403, sizeof(S403), id),
                            "This site is blocked, please contact administrator for more information.\n");
    }
    req->del("Proxy-Authorization");
    req->append("Via", identify);
    switch(stra.s){
    case Strategy::proxy:
        if(dest.addr.port == 0) {
            memcpy(&dest, &opt.Server, sizeof(dest));
            if(!stra.ext.empty() && parseDest(stra.ext.c_str(), &dest)){
                return response(rw, HttpResHeader::create(S500, sizeof(S500), id), "[[ext misformat]]\n");
            }
        }
        if(dest.addr.port == 0){
            return response(rw, HttpResHeader::create(S400, sizeof(S400), id), "[[server not set]]\n");
        }
        //req->set("X-Forwarded-For", "2001:da8:b000:6803:62eb:69ff:feb4:a6c2");
        req->chain_proxy = true;
        if(dest.credit.user[0]) {
            req->set("Proxy-Authorization", encodeCredit(&dest.credit));
        }else if(strlen(opt.rewrite_auth)){
            req->set("Proxy-Authorization", std::string("Basic ") + opt.rewrite_auth);
        }
        break;
    case Strategy::direct:
        dest.addr = req->Dest;
        dest.addr.port = req->getDport();
        if(!req->backend_name.empty() && req->has("X-Forwarded-For")) {
            if(opt.rproxy_keep_src) strncpy(dest.assign_src, req->get("X-Forwarded-For"), sizeof(dest.assign_src) - 1);
            if(!req->ismethod("CONNECT")) req->del("X-Forwarded-For");
        }
        if(strcmp(dest.addr.protocol, "icmp") == 0){
            return (new Ping(dest))->request(req, rw);
        }
        if(strcmp(dest.addr.protocol, "udp") == 0) {
            return (new Uhost(dest))->request(req, rw);
        }
        break;
    //rewrite 和 forward的唯一区别就是rewrite会修改host为目标地址
    case Strategy::rewrite:
        /* FALLTHROUGH */
    case Strategy::forward:
        if(stra.ext.empty()){
            return response(rw, HttpResHeader::create(S500, sizeof(S500), id), "[[destination not set]]\n");
        }
        dest.addr = req->Dest;
        strcpy(dest.addr.protocol, "tcp"); // rewrite and forward only support tcp
        if(dest.addr.port == 0) {
            dest.addr.port = req->getDport();
        }
        if(parseDest(stra.ext.c_str(), &dest)){
            return response(rw, HttpResHeader::create(S500, sizeof(S500), id), "[[ext misformat]]\n");
        }
        if(stra.s == Strategy::rewrite) {
            req->set("host", dumpAuthority(&dest.addr));
        } else {
            auto src = rw->getSrc();
            req->set("X-Forwarded-For", dumpAuthority(&src));
            if(const char* host = req->get("host")) {
                req->set("X-Forwarded-Host", host);
            }
            req->set("X-Forwarded-Proto", rw->isTls() ? "https" : "http");
            req->set("X-Forwarded-Port", std::to_string(req->getDport()));
        }
        break;
    default:
        return response(rw, HttpResHeader::create(S503, sizeof(S503), id), "[[BUG]]\n");
    }
    dest.addr.system_resolve = req->Dest.system_resolve;
    return Host::distribute(req, dest, rw);
}

std::map<std::string, Responser*> rproxys;

static std::vector<std::string> split(const std::string& s, char delimiter) {
    std::vector<std::string> tokens;
    std::string token;
    std::istringstream tokenStream(s);
    while (std::getline(tokenStream, token, delimiter)) {
        if (!token.empty()) {
            tokens.push_back(token);
        }
    }
    return tokens;
}

static bool extract_rproxy_target_url(const std::string& path, std::string& out_url) {
    if(!startwith(path.c_str(), "/rproxy/")) {
        return false;
    }
    size_t name_start = 8;
    size_t name_end = path.find('/', name_start);
    if(name_end == std::string::npos) {
        return false;
    }
    std::string target = path.substr(name_end + 1);
    if(target.empty()) {
        return false;
    }
    Addr dest{};
    char parsed_path[URLLIMIT] = {0};
    if(splitAddr(target.c_str(), &dest, parsed_path) != 0) {
        return false;
    }
    std::string url = dumpAddr(&dest);
    if(parsed_path[0]) {
        url += parsed_path;
    } else {
        url += "/";
    }
    out_url = url;
    return true;
}

static bool origin_from_url(const std::string& url, std::string& origin_out) {
    Addr dest{};
    if(splitAddr(url.c_str(), &dest, nullptr) != 0) {
        return false;
    }
    if(!dest.scheme[0] || !dest.hostname[0]) {
        return false; //无scheme的源不是合法的序列化形态
    }
    origin_out = dumpAddr(&dest);
    return true;
}

void rewrite_rproxy_req(std::shared_ptr<HttpReqHeader> req) {
    std::string rewritten_referer;
    const char* referer = req->get("Referer");
    if(referer) {
        std::string ref = referer;
        if(startwith(ref.c_str(), "/rproxy/")) {
            if(extract_rproxy_target_url(ref, rewritten_referer)) {
                req->set("Referer", rewritten_referer);
            }
        } else {
            Addr tmp{};
            char ref_path[URLLIMIT] = {0};
            if(splitAddr(ref.c_str(), &tmp, ref_path) == 0) {
                if(extract_rproxy_target_url(ref_path, rewritten_referer)) {
                    req->set("Referer", rewritten_referer);
                }
            }
        }
    }
    std::string marker_origin;
    if(const char* marker = req->get("X-Rproxy-Origin")) {
        marker_origin = marker;
    }
    req->del("X-Rproxy-Origin"); //标记头不透传给目标站
    std::string page_origin;
    if(!marker_origin.empty() && req->has("Sec-Fetch-Site", "same-origin")
       && origin_from_url(marker_origin, page_origin)) {
        //标记头经Sec-Fetch-Site门控后可信
    } else if(!rewritten_referer.empty() && origin_from_url(rewritten_referer, page_origin)) {
        //门控未过或无标记头时，退回Referer推导
    } else if(req->has("Origin") && req->has("Sec-Fetch-Site", "same-origin") && req->Dest.hostname[0]) {
        //标记头与Referer都推不出页面源：典型是 blob: Worker 内发起的请求
        page_origin = dumpAddr(&req->Dest);
    }
    if(strcmp(req->Dest.protocol, "websocket") == 0) {
        req->del("Origin");
        req->del("Sec-Fetch-Site");
        req->del("Sec-Fetch-Mode");
        req->del("Sec-Fetch-Dest");
        req->del("Sec-Fetch-User");
    } else if(req->has("Origin") && !page_origin.empty()) {
        req->set("Origin", page_origin);
    }
    if(req->has("Sec-Fetch-Site") && !req->has("Sec-Fetch-Site", "none")) {
        req->set("Sec-Fetch-Site", page_origin == dumpAddr(&req->Dest) ? "same-origin" : "cross-site");
    }
    const char* accept = req->get("Accept");
    bool is_document = req->ismethod("GET") && accept && strstr(accept, "text/html");
    if(req->has("Sec-Fetch-Mode")) {
        req->set("Sec-Fetch-Mode", is_document ? "navigate" : "cors");
    }
    if(req->has("Sec-Fetch-Dest")) {
        req->set("Sec-Fetch-Dest", is_document ? "document" : "empty");
    }
    if(req->has("Sec-Fetch-User")) {
        if(is_document) {
            req->set("Sec-Fetch-User", "?1");
        } else {
            req->del("Sec-Fetch-User");
        }
    }
    if(!opt.rproxy_delegate_auth) {
        req->del("Proxy-Authorization");
        req->del("X-Delegate-Auth");
        return;
    }
    req->set("X-Delegate-Auth", "1");
    const char* auth = req->get("Proxy-Authorization");
    if(auth == nullptr) {
        return;
    }
    if(req->cr.identifier[0] == 0) {
        return;
    }
    //重写认证信息
    char combined[AUTHLIMIT * 2 + 2];
    int len = snprintf(combined, sizeof(combined), "%s:%s", req->cr.user, req->cr.pass);
    char encoded[512];
    size_t elen = Base64Encode(combined, len, encoded);
    encoded[elen] = 0;
    req->set("Proxy-Authorization", std::string("Basic ") + encoded);
}

void distribute_rproxy(std::shared_ptr<HttpReqHeader> req, std::shared_ptr<MemRWer> rw, std::string rproxy_name) {
    uint64_t id = req->request_id;
    if(rproxy_name.empty()) {
        std::string path = req->path;
        auto fragment = split(req->path, '/');
        assert(fragment.size() >= 1 && fragment[0] == "rproxy");
        if(fragment.size() == 1) {
            if(!checkauth(rw->getSrc().hostname, req)){
                auto sheader = HttpResHeader::create(S401, sizeof(S401), id);
                sheader->set("WWW-Authenticate", "Basic realm=\"Secure Area\"");
                response(rw, sheader, "");
                return;
            }
            auto resh = HttpResHeader::create(S200, sizeof(S200), id);
            resh->set("Transfer-Encoding", "chunked");
            resh->set("Content-Type", "text/plain; charset=utf8");
            rw->SendHeader(resh);
            char buff[2048];
            rw->Send(Buffer{buff, (size_t)snprintf(buff, sizeof(buff), "======================================\n")});
            for(auto [name, rproxy]: rproxys) {
                rw->Send(Buffer{buff, (size_t)snprintf(buff, sizeof(buff), "%s [%p]: %s\n",
                                                       name.c_str(), rproxy, dumpAddr(rproxy->getPeer()).c_str())});
            }
            rw->Send(Buffer{buff, (size_t)snprintf(buff, sizeof(buff), "======================================\n")});
            rw->Send(nullptr);
            return;
        }
        if(fragment.size() < 3) {
            response(rw, HttpResHeader::create(S400, sizeof(S400), id), "");
            return;
        }
        rproxy_name = fragment[1];
        memset(&req->Dest.hostname, 0, sizeof(req->Dest.hostname));
        req->Dest.port = 0;
        if(strcmp(req->Dest.protocol, "websocket")) {
            memset(&req->Dest.protocol, 0, sizeof(req->Dest.protocol));
        }
        strcpy(req->Dest.scheme, "http");
        if(splitAddr(path.c_str() + 9 + rproxy_name.length(), &req->Dest, req->path)) {
            response(rw, HttpResHeader::create(S400, sizeof(S400), id), "");
            return;
        }
        if(strcmp(req->path, "/") == 0 && path.back() != '/'){
            // /rproxy/example.com => /rproxy/example.com/

            auto resh = HttpResHeader::create(S308, sizeof(S308), id);
            resh->set("Location", path + '/');
            response(rw, resh, "");
            return;
        }
        req->postparse();
        LOGD(DFILE, "rproxy: %s -> %s\n", path.c_str(), req->geturl().c_str());
    }
    const auto& src = rw->getSrc();
    req->set("X-Forwarded-For", dumpAuthority(&src));
    req->backend_name = rproxy_name;
    if(rproxy_name == "local") {
        rewrite_rproxy_req(req);
        return distribute(req, rw);
    }
    if(!opt.rproxy_delegate_auth && !checkauth(rw->getSrc().hostname, req)){
        auto sheader = HttpResHeader::create(S401, sizeof(S401), id);
        sheader->set("WWW-Authenticate", "Basic realm=\"Secure Area\"");
        response(rw, sheader, "");
        return;
    }
    if(rproxys.count(rproxy_name) == 0) {
        response(rw, HttpResHeader::create(S404, sizeof(S404), id), "");
        return;
    }
    req->chain_proxy = true;
    rewrite_rproxy_req(req);
    rproxys[rproxy_name]->request(req, rw);
}

static std::string rewrite_reporting_endpoint_value(const std::string& value,
                                                    const std::string& prefix_abs,
                                                    const std::string& prefix_rel) {
    if(value.empty()) {
        return value;
    }
    if(value[0] == '/') {
        return prefix_rel + value;
    }
    if(startwith(value.c_str(), "http")) {
        return prefix_abs + value;
    }
    return value;
}

static void rewrite_rproxy_reporting_endpoints(std::shared_ptr<HttpReqHeader> req, std::shared_ptr<HttpResHeader> res) {
    if(!res->has("Reporting-Endpoints")) {
        return;
    }
    const auto& rproxy = req->backend_name;
    if(rproxy.empty()) return;

    std::string endpoints = res->get("Reporting-Endpoints");
    std::string prefix_abs = std::string("/rproxy/") + rproxy + "/";
    std::string prefix_rel = prefix_abs + dumpAddr(&req->Dest);

    std::string new_endpoints;
    new_endpoints.reserve(endpoints.size() * 2);

    size_t pos = 0;
    while(pos < endpoints.size()) {
        size_t eq = endpoints.find('=', pos);
        if(eq == std::string::npos) {
            new_endpoints += endpoints.substr(pos);
            break;
        }

        new_endpoints += endpoints.substr(pos, eq - pos + 1);
        pos = eq + 1;
        while(pos < endpoints.size() && std::isspace(static_cast<unsigned char>(endpoints[pos]))) {
            new_endpoints += endpoints[pos];
            pos++;
        }

        if(pos >= endpoints.size() || endpoints[pos] != '"') {
            res->set("Reporting-Endpoints", endpoints);
            return;
        }
        new_endpoints += '"';
        pos++;

        size_t value_start = pos;
        bool escaped = false;
        while(pos < endpoints.size()) {
            char c = endpoints[pos];
            if(escaped) {
                escaped = false;
                pos++;
                continue;
            }
            if(c == '\\') {
                escaped = true;
                pos++;
                continue;
            }
            if(c == '"') {
                break;
            }
            pos++;
        }
        if(pos >= endpoints.size()) {
            res->set("Reporting-Endpoints", endpoints);
            return;
        }

        std::string value = endpoints.substr(value_start, pos - value_start);
        new_endpoints += rewrite_reporting_endpoint_value(value, prefix_abs, prefix_rel);
        new_endpoints += '"';
        pos++;
    }

    res->set("Reporting-Endpoints", new_endpoints);
}

static void rewrite_rproxy_cookie(std::shared_ptr<HttpReqHeader> req, std::shared_ptr<HttpResHeader> res) {
    if(res->cookies.empty()) {
        return;
    }
    const auto& rproxy = req->backend_name;
    if(rproxy.empty()) {
        return;
    }
    std::string prefix = std::string("/rproxy/") + rproxy + "/" + dumpAddr(&req->Dest);

    std::set<std::string> new_cookies;
    for(const auto& cookie_str : res->cookies) {
        Cookie cookie(cookie_str);
        if (cookie.path.empty() || cookie.path[0] != '/') {
            cookie.path = "/" + cookie.path;
        }
        cookie.path = prefix + cookie.path;
        cookie.domain.clear();

        new_cookies.insert(cookie.toString());
    }
    res->cookies = new_cookies;
}

void rewrite_rproxy_res(std::shared_ptr<HttpReqHeader> req, std::shared_ptr<HttpResHeader> res) {
    if(!req || !res) {
        return;
    }
    const auto& rproxy = req->backend_name;
    if(rproxy.empty()) {
        return;
    }
    rewrite_rproxy_cookie(req, res);
    rewrite_rproxy_reporting_endpoints(req, res);

    // Strip restrictive security headers
    res->del("Content-Security-Policy");
    res->del("Content-Security-Policy-Report-Only");
    res->del("X-Content-Security-Policy");
    res->del("X-Webkit-CSP");
    res->del("Strict-Transport-Security");
    res->del("X-Frame-Options");

    // Inject permissive CORS headers
    res->set("Access-Control-Allow-Origin", "*");
    res->set("Access-Control-Allow-Methods", "GET, POST, OPTIONS, PUT, DELETE, PATCH");
    res->set("Access-Control-Allow-Headers", "*");
    if(!res->has("Location")) {
        return;
    }

    std::string location = res->get("Location");
    if(location.empty() || startwith(location.c_str(), "/rproxy/")) {
        return;
    }

    std::string prefix = std::string("/rproxy/") + rproxy + "/";
    if(location.size() >= 2 && location[0] == '/' && location[1] == '/') {
        /*
        *   //example.com => /rproxy/<name>/http://example.com
        */
        const char* scheme = req->Dest.scheme[0] ? req->Dest.scheme : "http";
        res->set("Location", prefix + std::string(scheme) + ":" + location);
        return;
    }

    Addr parsed{};
    char parsed_path[URLLIMIT] = {0};
    if(splitAddr(location.c_str(), &parsed, parsed_path) != 0) {
        return;
    }

    if(parsed.scheme[0]) {
        // http://example.com/... => /rproxy/<name>/http://example.com/...
        res->set("Location", prefix + location);
        return;
    }

    // concat last / + path
    std::string new_location = prefix + dumpAddr(&req->Dest) + (parsed_path[0] ? std::string(parsed_path) : "/");
    res->set("Location", new_location);
}
