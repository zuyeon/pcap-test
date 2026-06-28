#include <pcap.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdint.h>
#include <arpa/inet.h>

typedef struct {
    uint8_t dst_mac[6];
    uint8_t src_mac[6];
    uint16_t type;
} EthHdr;

typedef struct {
    uint8_t v_hl;
    uint8_t tos;
    uint16_t total_len;
    uint16_t id;
    uint16_t frag_off;
    uint8_t ttl;
    uint8_t protocol;
    uint16_t checksum;
    uint8_t src_ip[4];
    uint8_t dst_ip[4];
} IpHdr;

typedef struct {
    uint16_t src_port;
    uint16_t dst_port;
    uint32_t seq;
    uint32_t ack;
    uint8_t offset;
    uint8_t flags;
    uint16_t window;
    uint16_t checksum;
    uint16_t urgent;
} TcpHdr;

void usage() {
    printf("syntax: pcap-test <interface>\n");
    printf("sample: pcap-test wlan0\n");
}

typedef struct {
    char* dev_;
} Param;

Param param = {
    .dev_ = NULL
};

bool parse(Param* param, int argc, char* argv[]) {
    if (argc != 2) {
        usage();
        return false;
    }
    param->dev_ = argv[1];
    return true;
}

void print_mac(uint8_t* mac) {
    printf("%02x:%02x:%02x:%02x:%02x:%02x",
           mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

void print_data(const u_char* data, int len) {
    if (len <= 0) return;
    if (len > 20) len = 20;

    for (int i = 0; i < len; i++) {
        printf("%02x ", data[i]);
    }
}

int main(int argc, char* argv[]) {
    if (!parse(&param, argc, argv))
        return -1;

    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_t* pcap = pcap_open_live(param.dev_, BUFSIZ, 1, 1000, errbuf);
    if (pcap == NULL) {
        fprintf(stderr, "pcap_open_live(%s) return null - %s\n", param.dev_, errbuf);
        return -1;
    }

    while (true) {
        struct pcap_pkthdr* header;
        const u_char* packet;
        int res = pcap_next_ex(pcap, &header, &packet);

        if (res == 0) continue;

        if (res == PCAP_ERROR || res == PCAP_ERROR_BREAK) {
            printf("pcap_next_ex return %d(%s)\n", res, pcap_geterr(pcap));
            break;
        }

        if (header->caplen < sizeof(EthHdr)) continue;

        EthHdr* eth = (EthHdr*)packet;

        if (ntohs(eth->type) != 0x0800) continue;

        if (header->caplen < sizeof(EthHdr) + sizeof(IpHdr)) continue;

	IpHdr* ip = (IpHdr*)(packet + sizeof(EthHdr));

	int ip_len = (ip->v_hl & 0x0f) * 4;

	if (ip_len < 20) continue;

	if (header->caplen < sizeof(EthHdr) + ip_len) continue;

	if (ip->protocol != 6) continue;

	int tcp_offset = sizeof(EthHdr) + ip_len;

	if (header->caplen < tcp_offset + sizeof(TcpHdr)) continue;

	TcpHdr* tcp = (TcpHdr*)(packet + tcp_offset);

	int tcp_len = ((tcp->offset >> 4) & 0x0f) * 4;

	if (tcp_len < 20) continue;

	if (header->caplen < tcp_offset + tcp_len) continue;

	int total_len = ntohs(ip->total_len);
	int data_len = total_len - ip_len - tcp_len;

	if (data_len < 0) data_len = 0;

	int captured_data_len = header->caplen - tcp_offset - tcp_len;

	if (data_len > captured_data_len) {
    		data_len = captured_data_len;
	}

	const u_char* data = packet + tcp_offset + tcp_len;

        printf("====================================\n");

        printf("src mac : ");
        print_mac(eth->src_mac);
        printf("\n");

        printf("dst mac : ");
        print_mac(eth->dst_mac);
        printf("\n");

        printf("src ip  : %u.%u.%u.%u\n",
               ip->src_ip[0], ip->src_ip[1], ip->src_ip[2], ip->src_ip[3]);

        printf("dst ip  : %u.%u.%u.%u\n",
               ip->dst_ip[0], ip->dst_ip[1], ip->dst_ip[2], ip->dst_ip[3]);

        printf("src port: %u\n", ntohs(tcp->src_port));
        printf("dst port: %u\n", ntohs(tcp->dst_port));

        printf("data    : ");
        print_data(data, data_len);
        printf("\n");
    }

    pcap_close(pcap);
}
