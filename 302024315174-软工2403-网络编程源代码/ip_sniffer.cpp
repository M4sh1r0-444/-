#define _WINSOCK_DEPRECATED_NO_WARNINGS
#include <winsock2.h>       // Windows ????????????
#include <windows.h>        // Windows API ????
#include <iostream>
#include <iomanip>
#include <mstcpip.h>        // ???? SIO_RCVALL ?? ioctl ??????????????????????????
#pragma comment(lib, "ws2_32.lib")

// IPv4 ???????????????????壩
struct ip_header
{
    unsigned char ihl : 4;       // IP?????
    unsigned char version : 4;   // IPЭ??汾
    unsigned char tos;           // ????????
    unsigned short tot_len;      // ???????????????
    unsigned short id;           // ?????
    unsigned short frag_off;     // ??? + ??????????????
    unsigned char ttl;
    unsigned char protocol;      // ???Э??????
    unsigned short check;        // ???У???
    unsigned int saddr;          // ???????????????
    unsigned int daddr;          // ????????????????
};

int main() 
{
    // ????? Winsock ???汾 2.2??
    WSADATA wsaData;
    if (WSAStartup(MAKEWORD(2, 2), &wsaData) != 0) 
    {
        std::cerr << "WSAStartup failed.\n";
        return -1;
    }

    // ???????????
    SOCKET sock = socket(AF_INET, SOCK_RAW, IPPROTO_IP);
    if (sock == INVALID_SOCKET)  
    {
        std::cerr << "socket() failed: " << WSAGetLastError() << "\n";
        WSACleanup();
        return -1;
    }

    // ?????????????
    char hostname[256];
    if (gethostname(hostname, sizeof(hostname)) != 0) 
    {
        std::cerr << "gethostname failed.\n";
        closesocket(sock);
        WSACleanup();
        return -1;
    }

    // ????????????IP???
    struct hostent* host = gethostbyname(hostname);
    if (!host)  
    {
        std::cerr << "gethostbyname failed.\n";
        closesocket(sock);
        WSACleanup();
        return -1;
    }

    // ??????????
    sockaddr_in localAddr{};
    localAddr.sin_family = AF_INET;

    // ??????IP
    localAddr.sin_addr.s_addr = ((struct in_addr*)host->h_addr_list[0])->s_addr;

    // ??????? IP
    if (bind(sock, (sockaddr*)&localAddr, sizeof(localAddr)) == SOCKET_ERROR) 
    {
        std::cerr << "bind() failed: " << WSAGetLastError() << "\n";
        closesocket(sock);
        WSACleanup();
        return -1;
    }

    // ??????????? IP ???????????????
    // ???????????
    DWORD dwValue = RCVALL_ON;
    if (WSAIoctl(sock, SIO_RCVALL, &dwValue, sizeof(dwValue), NULL, 0, &dwValue, NULL, NULL) == SOCKET_ERROR) 
    {
        std::cerr << "WSAIoctl(SIO_RCVALL) failed: " << WSAGetLastError() << "\n";
        std::cerr << "Note: This requires administrator privileges.\n";
        closesocket(sock);
        WSACleanup();
        return -1;
    }

    // ???????
    std::cout << "Capturing IP packets... Press Ctrl+C to stop.\n\n";

    // ?????????
    char buffer[65536];
    int bytesRecv;

    for (int pktCount = 0; pktCount < 10; ++pktCount) // ????10???????
    { 
        bytesRecv = recv(sock, buffer, sizeof(buffer), 0);

        // ????????????????????????IP???
        if (bytesRecv < (int)sizeof(ip_header)) 
        {
            continue;
        }

        ip_header* iph = (ip_header*)buffer;

        // ??????
        std::cout << "=== IP Packet ===\n";
        std::cout << "?汾??: " << (int)iph->version << "\n";
        std::cout << "?????: " << ntohs(iph->tot_len) << " ???\n";

        // ???????λ??????
        unsigned short frag_off_net = ntohs(iph->frag_off);
        unsigned char flags = (frag_off_net >> 13) & 0x07;   // ??3λ
        unsigned short frag_offset = frag_off_net & 0x1FFF;  // ??13λ

        std::cout << "???λ: ";
        if (flags & 0x04) std::cout << "Reserved "; // ????λ
        if (flags & 0x02) std::cout << "DF ";       // ??????
        if (flags & 0x01) std::cout << "MF ";       // ???и?????
        if (flags == 0) std::cout << "None";
        std::cout << "\n";

        std::cout << "????: " << frag_offset << " (??λ: 8???)\n";
        std::cout << "Э??: " << (int)iph->protocol << "\n";

        // ??? IP ????????????
        struct in_addr src, dst;
        src.s_addr = iph->saddr;
        dst.s_addr = iph->daddr;
        std::cout << "????: " << inet_ntoa(src) << "\n";
        std::cout << "?????: " << inet_ntoa(dst) << "\n";
        std::cout << "-------------------\n";
    }

    // ???
    dwValue = RCVALL_OFF;
    WSAIoctl(sock, SIO_RCVALL, &dwValue, sizeof(dwValue), NULL, 0, &dwValue, NULL, NULL);

    closesocket(sock);
    WSACleanup();
    return 0;
}