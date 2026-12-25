#include <sys/types.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <net/if.h>
#include <net/if_media.h>
#include <netinet/in.h>
#include <netinet/if_ether.h>
#include <net80211/ieee80211.h>
#include <net80211/ieee80211_ioctl.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <util.h>

typedef struct
{
    uint8_t length;
    uint8_t name[32];
    uint8_t secured;
    uint8_t signal;
} entry;

int anywifi_socket(void)
{
    return socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
}

int anywifi_current(int fd, const char *name, entry *out)
{
    struct ifreq req = { 0 };
    struct ieee80211_nwid id = { 0 };
    struct ifmediareq media = { 0 };
    strlcpy(req.ifr_name, name, sizeof(req.ifr_name));
    req.ifr_data = (caddr_t)&id;
    if (ioctl(fd, SIOCG80211NWID, &req) == -1)
    {
        return -1;
    }
    strlcpy(media.ifm_name, name, sizeof(media.ifm_name));
    if (ioctl(fd, SIOCGIFMEDIA, &media) == -1)
    {
        return -1;
    }
    if (!(media.ifm_status & IFM_ACTIVE))
    {
        return 0;
    }
    out->length = id.i_len;
    memcpy(out->name, id.i_nwid, sizeof(out->name));
    return 1;
}

int anywifi_list(int fd, const char *name, entry *out, size_t count, int saved)
{
    if (saved)
    {
        struct ieee80211_joinreq_all list = {0};
        strlcpy(list.ja_ifname, name, sizeof(list.ja_ifname));
        list.ja_node = calloc(count, sizeof(*list.ja_node));
        if (!list.ja_node)
        {
            return -1;
        }
        list.ja_size = count * sizeof(*list.ja_node);
        int rc = ioctl(fd, SIOCG80211JOINALL, &list);
        if (rc == 0)
        {
            for (int i = 0; i < list.ja_nodes; ++i)
            {
                out[i].length = list.ja_node[i].i_len;
                memcpy(out[i].name, list.ja_node[i].i_nwid, sizeof(out[i].name));
            }
        }
        free(list.ja_node);
        return rc == 0 ? list.ja_nodes : -1;
    }

    struct ifreq req = {0};
    strlcpy(req.ifr_name, name, sizeof(req.ifr_name));
    if (ioctl(fd, SIOCS80211SCAN, &req) == -1)
    {
        return -1;
    }
    struct ieee80211_nodereq_all list = {0};
    strlcpy(list.na_ifname, name, sizeof(list.na_ifname));
    list.na_node = calloc(count, sizeof(*list.na_node));
    if (!list.na_node)
    {
        return -1;
    }
    list.na_size = count * sizeof(*list.na_node);
    int rc = ioctl(fd, SIOCG80211ALLNODES, &list);
    if (rc == 0)
    {
        for (int i = 0; i < list.na_nodes; ++i)
        {
            struct ieee80211_nodereq *ap = &list.na_node[i];
            out[i].length = ap->nr_nwid_len;
            memcpy(out[i].name, ap->nr_nwid, sizeof(out[i].name));
            out[i].secured = !!(ap->nr_capinfo & IEEE80211_CAPINFO_PRIVACY);
            int level = ap->nr_max_rssi ? (int)IEEE80211_NODEREQ_RSSI(ap) : (ap->nr_rssi + 100) * 2;
            out[i].signal = level < 0 ? 0 : level > 100 ? 100 : level;
        }
    }
    free(list.na_node);
    return rc == 0 ? list.na_nodes : -1;
}

int anywifi_connect(
    int fd,
    const char *name,
    const uint8_t *ssid,
    size_t len,
    const char *pass,
    size_t passlen
)
{
    struct ifreq req = {0};
    struct ieee80211_nwid id = {0};
    struct ieee80211_wpapsk key = {0};
    struct ieee80211_wpaparams wpa = {0};
    if (len == 0 || len > sizeof(id.i_nwid))
    {
        errno = EINVAL;
        return -1;
    }
    strlcpy(req.ifr_name, name, sizeof(req.ifr_name));
    id.i_len = len;
    memcpy(id.i_nwid, ssid, len);
    req.ifr_data = (caddr_t)&id;
    if (passlen && pkcs5_pbkdf2(pass, passlen, ssid, len, key.i_psk, sizeof(key.i_psk), 4096) != 0)
    {
        return -1;
    }
    int rc = ioctl(fd, SIOCS80211NWID, &req);
    if (rc == 0 && passlen)
    {
        key.i_enabled = 1;
        strlcpy(key.i_name, name, sizeof(key.i_name));
        rc = ioctl(fd, SIOCS80211WPAPSK, &key);
        if (rc == 0)
        {
            wpa.i_enabled = 1;
            wpa.i_protos = IEEE80211_WPA_PROTO_WPA2;
            strlcpy(wpa.i_name, name, sizeof(wpa.i_name));
            rc = ioctl(fd, SIOCS80211WPAPARMS, &wpa);
        }
    }
    explicit_bzero(&key, sizeof(key));
    return rc;
}
