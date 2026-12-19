#Cmake file for library tcpip.a
#Author:   choury
#Created:  2022/7/8

set(tcpip_src
        ip_pack.cpp
        ipbase.cpp
        tcp.cpp
        udp.cpp
        icmp.cpp
        tunio.cpp
        tapio.cpp
        )

target_sources(prot PRIVATE ${tcpip_src})

add_executable(tcp_test tcp_test.cpp tcp.cpp ip_pack.cpp ipbase.cpp ../../misc/buffer.cpp ../../misc/job.cpp)
target_compile_definitions(tcp_test PRIVATE SPROXY_FAKE_CLOCK=1)
target_link_libraries(tcp_test PRIVATE sproxy_headers)
