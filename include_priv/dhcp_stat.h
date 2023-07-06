#ifndef __DHCP_STAT_H__
#define __DHCP_STAT_H__

typedef enum _dhclient_counter {
    DHCLIENT_CNT_NO_CORRUPT,
    DHCLIENT_CNT_NO_RECV_OFFER,
    DHCLIENT_CNT_NO_RECV_ACK,
    DHCLIENT_CNT_NO_RECV_NAK,
    DHCLIENT_CNT_NO_RECV_BOOTREPLY,
    DHCLIENT_CNT_NO_RECV_FORCERENEW,
    DHCLIENT_CNT_NO_RECV_OTHER,
    DHCLIENT_CNT_NO_SENT_DISCOVER,
    DHCLIENT_CNT_NO_SENT_REQUEST,
    DHCLIENT_CNT_NO_SENT_DECLINE,
    DHCLIENT_CNT_NO_SENT_RELEASE,
    DHCLIENT_CNT_NO_SENT_INFORM,
    DHCLIENT_CNT_NO_SENT_FAILURE,
    DHCLIENT_CNT_NUMBER
} DHCLIENT_COUNTER;

typedef struct _dhclient_stats {
    unsigned short counter[DHCLIENT_CNT_NUMBER];
} dhclient_stats_t;

void dhcp_stat_init(void);

void dhcp_stat_inc_counter(DHCLIENT_COUNTER dhclient_counter);

unsigned long dhcp_stat_get_counter(DHCLIENT_COUNTER dhclient_counter);

#endif
