#define _DEFAULT_SOURCE
#define _POSIX_C_SOURCE 200809L
#ifdef __APPLE__
#define _DARWIN_C_SOURCE
#endif

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#if defined(__linux__) || defined(__APPLE__)
#include <stdio.h>
#include <sys/stat.h>
#include <openssl/bio.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/sha.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#endif

#define WRATH_SERIAL_MAX_PATH 256u
#define WRATH_SERIAL_MAX_CHUNK 65536u
#define WRATH_MDNS_GROUP "224.0.0.251"
#define WRATH_MDNS_PORT 5353u
#define WRATH_MDNS_MAX_DGRAM 65507u

#define WRATH_UDP_MAX_SLOTS 64
#define WRATH_UDP_MAX_DGRAM 65507u
#define WRATH_UDP_MAX_IP 64u
#define WRATH_UDP_POLL_SLICE_MS 250
#define WRATH_UDP_MAX_RECV_TIMEOUT_MS 2000u

#define WRATH_TLS_MAX_SLOTS 256
#define WRATH_TLS_MAX_IP 128u
#define WRATH_TLS_MAX_SNI 256u
#define WRATH_TLS_MAX_PATH 4096u
#define WRATH_TLS_MAX_WRITE_CHUNK 16384u
#define WRATH_TLS_MAX_READ_CHUNK 65536u
#define WRATH_TLS_MAX_PINNED_CERTS 16u
#define WRATH_TLS_MAX_CERT_DER 16384u
#define WRATH_TLS_MAX_CA_FILE_BYTES (512u * 1024u)
#define WRATH_TLS_MAX_CA_CERTS 512u

#define WRATH_TLS_ERR_BAD_ARG (-1)
#define WRATH_TLS_ERR_EOF (-2)
#define WRATH_TLS_ERR_TCP_FAIL (-3)
#define WRATH_TLS_ERR_CTX_FAIL (-4)
#define WRATH_TLS_ERR_CA_FAIL (-5)
#define WRATH_TLS_ERR_CERT_FAIL (-6)
#define WRATH_TLS_ERR_HANDSHAKE (-7)
#define WRATH_TLS_ERR_VERIFY (-8)
#define WRATH_TLS_ERR_TABLE_FULL (-9)
#define WRATH_TLS_ERR_IO (-10)
#define WRATH_TLS_ERR_TIMEOUT (-11)
#define WRATH_TLS_ERR_SNI_FAIL (-12)
#define WRATH_TLS_ERR_SPKI_FAIL (-13)
#define WRATH_TLS_ERR_CLOSED (-14)

#define WRATH_AES128_KEY_LEN 16u
#define WRATH_AES128_IV_LEN 16u
#define WRATH_AES_BLOCK_LEN 16u
#define WRATH_CRYPTO_MAX_INPUT_BYTES (16u * 1024u * 1024u)

#define WRATH_CRYPTO_ERR_BAD_ARG (-1)
#define WRATH_CRYPTO_ERR_BUF_TOO_SMALL (-2)
#define WRATH_CRYPTO_ERR_BAD_PADDING (-3)
#define WRATH_CRYPTO_ERR_CIPHER (-4)

static int32_t hw_neg_errno(int fallback) {
    int e = errno;
    if (e <= 0) {
        e = fallback;
    }
    return -(int32_t)e;
}

static uint64_t hw_now_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0 || ts.tv_sec < 0) {
        return 0;
    }
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)(ts.tv_nsec / 1000000L);
}

static uint64_t hw_deadline_ms(uint32_t timeout_ms) {
    uint64_t now = hw_now_ms();
    uint64_t add = (uint64_t)timeout_ms;
    if (UINT64_MAX - now < add) {
        return UINT64_MAX;
    }
    return now + add;
}

static int hw_remaining_ms(uint64_t deadline) {
    uint64_t now = hw_now_ms();
    if (now >= deadline) {
        return 0;
    }
    uint64_t diff = deadline - now;
    if (diff > (uint64_t)INT_MAX) {
        return INT_MAX;
    }
    return (int)diff;
}

static int hw_copy_cstr(const uint8_t *src, uint64_t len, char *dst, size_t dst_cap) {
    if (dst == NULL || dst_cap == 0 || len >= (uint64_t)dst_cap) {
        return 0;
    }
    if (len > 0) {
        if (src == NULL || memchr(src, 0, (size_t)len) != NULL) {
            return 0;
        }
        memcpy(dst, src, (size_t)len);
    }
    dst[len] = '\0';
    return 1;
}

#ifndef SOCK_CLOEXEC
static int hw_set_cloexec(int fd) {
    int flags = fcntl(fd, F_GETFD);
    if (flags < 0) {
        return -1;
    }
    if (fcntl(fd, F_SETFD, flags | FD_CLOEXEC) < 0) {
        return -1;
    }
    return 0;
}
#endif

#ifndef SOCK_NONBLOCK
static int hw_set_nonblock(int fd) {
    int flags = fcntl(fd, F_GETFL);
    if (flags < 0) {
        return -1;
    }
    if (fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
        return -1;
    }
    return 0;
}
#endif

static int hw_socket_cloexec(int domain, int type, int protocol, int nonblock) {
    int flags = type;
#ifdef SOCK_CLOEXEC
    flags |= SOCK_CLOEXEC;
#endif
#ifdef SOCK_NONBLOCK
    if (nonblock) {
        flags |= SOCK_NONBLOCK;
    }
#endif
    int fd = socket(domain, flags, protocol);
    if (fd < 0) {
        return -1;
    }
#ifndef SOCK_CLOEXEC
    if (hw_set_cloexec(fd) < 0) {
        int saved = errno;
        (void)close(fd);
        errno = saved;
        return -1;
    }
#endif
#ifndef SOCK_NONBLOCK
    if (nonblock && hw_set_nonblock(fd) < 0) {
        int saved = errno;
        (void)close(fd);
        errno = saved;
        return -1;
    }
#endif
    return fd;
}

static pthread_once_t g_sigpipe_once = PTHREAD_ONCE_INIT;

static void hw_ignore_sigpipe_once(void) {
    (void)signal(SIGPIPE, SIG_IGN);
}

static void hw_ignore_sigpipe(void) {
    (void)pthread_once(&g_sigpipe_once, hw_ignore_sigpipe_once);
}

static void hw_set_nosigpipe(int fd) {
#if defined(__APPLE__) && defined(SO_NOSIGPIPE)
    int one = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#else
    (void)fd;
#endif
}

static int hw_baud_to_speed(uint32_t baud, speed_t *out) {
    switch (baud) {
        case 9600u:
            *out = B9600;
            return 1;
        case 19200u:
            *out = B19200;
            return 1;
        case 38400u:
            *out = B38400;
            return 1;
        case 57600u:
            *out = B57600;
            return 1;
        case 115200u:
            *out = B115200;
            return 1;
        default:
            return 0;
    }
}

/* ---------- POSIX serial ---------- */

int32_t wrath_hw_serial_open(const uint8_t *path, uint64_t path_len, uint32_t baud) {
    char cpath[WRATH_SERIAL_MAX_PATH];
    hw_ignore_sigpipe();
    speed_t speed;

    if (path_len == 0 || path_len >= (uint64_t)WRATH_SERIAL_MAX_PATH) {
        return -EINVAL;
    }
    if (!hw_copy_cstr(path, path_len, cpath, sizeof(cpath))) {
        return -EINVAL;
    }
    if (!hw_baud_to_speed(baud, &speed)) {
        return -EINVAL;
    }

    int fd = open(cpath, O_RDWR | O_NOCTTY | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) {
        return hw_neg_errno(EIO);
    }

    struct termios tio;
    memset(&tio, 0, sizeof(tio));
    if (tcgetattr(fd, &tio) < 0) {
        int32_t err = hw_neg_errno(ENOTTY);
        close(fd);
        return err;
    }

    cfmakeraw(&tio);
    tio.c_cflag |= (tcflag_t)(CLOCAL | CREAD);
    tio.c_cflag &= (tcflag_t)~(PARENB | PARODD | CSTOPB | CSIZE);
    tio.c_cflag |= (tcflag_t)CS8;
#ifdef CRTSCTS
    tio.c_cflag &= (tcflag_t)~CRTSCTS;
#endif
    tio.c_iflag &= (tcflag_t)~(IXON | IXOFF | IXANY);
    tio.c_cc[VMIN] = 0;
    tio.c_cc[VTIME] = 0;

    if (cfsetispeed(&tio, speed) < 0 || cfsetospeed(&tio, speed) < 0) {
        int32_t err = hw_neg_errno(EINVAL);
        close(fd);
        return err;
    }
    if (tcsetattr(fd, TCSANOW, &tio) < 0) {
        int32_t err = hw_neg_errno(EIO);
        close(fd);
        return err;
    }

    return (int32_t)fd;
}

int64_t wrath_hw_serial_write(int32_t fd, const uint8_t *buf, uint64_t len, uint32_t timeout_ms) {
    hw_ignore_sigpipe();
    if (fd < 0) {
        return (int64_t)-EBADF;
    }
    if (len == 0) {
        return 0;
    }
    if (buf == NULL || len > (uint64_t)INT64_MAX) {
        return (int64_t)-EINVAL;
    }

    uint64_t deadline = hw_deadline_ms(timeout_ms);
    uint64_t written = 0;

    while (written < len) {
        uint64_t left = len - written;
        size_t chunk = (size_t)(left > WRATH_SERIAL_MAX_CHUNK ? WRATH_SERIAL_MAX_CHUNK : left);
        ssize_t n = write(fd, buf + written, chunk);
        if (n > 0) {
            written += (uint64_t)n;
            continue;
        }
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n == 0 || (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))) {
            int rem = hw_remaining_ms(deadline);
            if (rem <= 0) {
                return written > 0 ? (int64_t)written : (int64_t)-ETIMEDOUT;
            }
            struct pollfd pfd;
            pfd.fd = fd;
            pfd.events = POLLOUT;
            pfd.revents = 0;
            int pr = poll(&pfd, 1, rem);
            if (pr < 0) {
                if (errno == EINTR) {
                    continue;
                }
                return (int64_t)hw_neg_errno(EIO);
            }
            if (pr == 0) {
                return written > 0 ? (int64_t)written : (int64_t)-ETIMEDOUT;
            }
            if (pfd.revents & POLLNVAL) {
                return (int64_t)-EBADF;
            }
            if (pfd.revents & (POLLERR | POLLHUP)) {
                return (int64_t)-EIO;
            }
            continue;
        }
        return (int64_t)hw_neg_errno(EIO);
    }

    return (int64_t)written;
}

int64_t wrath_hw_serial_read(int32_t fd, uint8_t *buf, uint64_t cap, uint32_t timeout_ms) {
    if (fd < 0) {
        return (int64_t)-EBADF;
    }
    if (cap == 0) {
        return 0;
    }
    if (buf == NULL) {
        return (int64_t)-EINVAL;
    }

    size_t to_read = (size_t)(cap > WRATH_SERIAL_MAX_CHUNK ? WRATH_SERIAL_MAX_CHUNK : cap);
    uint64_t deadline = hw_deadline_ms(timeout_ms);

    for (;;) {
        int rem = hw_remaining_ms(deadline);
        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        int pr = poll(&pfd, 1, rem);
        if (pr < 0) {
            if (errno == EINTR) {
                continue;
            }
            return (int64_t)hw_neg_errno(EIO);
        }
        if (pr == 0) {
            return 0;
        }
        if (pfd.revents & POLLNVAL) {
            return (int64_t)-EBADF;
        }
        if ((pfd.revents & (POLLERR | POLLHUP)) && !(pfd.revents & POLLIN)) {
            return (int64_t)-EIO;
        }

        ssize_t n = read(fd, buf, to_read);
        if (n > 0) {
            return (int64_t)n;
        }
        if (n == 0) {
            /* poll() reported readiness (e.g. POLLIN | POLLHUP on USB-serial unplug); EOF is disconnect, not timeout. */
            return (int64_t)-EIO;
        }
        if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
            if ((errno == EAGAIN || errno == EWOULDBLOCK) && (pfd.revents & (POLLERR | POLLHUP))) {
                return (int64_t)-EIO;
            }
            if (hw_remaining_ms(deadline) <= 0) {
                return 0;
            }
            continue;
        }
        return (int64_t)hw_neg_errno(EIO);
    }
}

int32_t wrath_hw_serial_close(int32_t fd) {
    if (fd < 0) {
        return -EBADF;
    }
    if (close(fd) < 0) {
        return hw_neg_errno(EIO);
    }
    return 0;
}

/* ---------- mDNS multicast UDP (224.0.0.251:5353) ---------- */

int32_t wrath_hw_mdns_open(void) {
    hw_ignore_sigpipe();
    int fd = hw_socket_cloexec(AF_INET, SOCK_DGRAM, 0, 1);
    if (fd < 0) {
        return hw_neg_errno(EIO);
    }
    hw_set_nosigpipe(fd);

    int one = 1;
    if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)) < 0) {
        int32_t err = hw_neg_errno(EIO);
        close(fd);
        return err;
    }
#ifdef SO_REUSEPORT
    if (setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one)) < 0) {
        int32_t err = hw_neg_errno(EIO);
        close(fd);
        return err;
    }
#endif

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons((uint16_t)WRATH_MDNS_PORT);
    if (bind(fd, (const struct sockaddr *)&addr, sizeof(addr)) < 0) {
        int32_t err = hw_neg_errno(EIO);
        close(fd);
        return err;
    }

    struct ip_mreq mreq;
    memset(&mreq, 0, sizeof(mreq));
    if (inet_pton(AF_INET, WRATH_MDNS_GROUP, &mreq.imr_multiaddr) != 1) {
        close(fd);
        return -EINVAL;
    }
    mreq.imr_interface.s_addr = htonl(INADDR_ANY);
    if (setsockopt(fd, IPPROTO_IP, IP_ADD_MEMBERSHIP, &mreq, sizeof(mreq)) < 0) {
        int32_t err = hw_neg_errno(EIO);
        close(fd);
        return err;
    }

    unsigned char ttl = 255u;
    if (setsockopt(fd, IPPROTO_IP, IP_MULTICAST_TTL, &ttl, sizeof(ttl)) < 0) {
        int32_t err = hw_neg_errno(EIO);
        close(fd);
        return err;
    }

    unsigned char loop = 1u;
    if (setsockopt(fd, IPPROTO_IP, IP_MULTICAST_LOOP, &loop, sizeof(loop)) < 0) {
        int32_t err = hw_neg_errno(EIO);
        close(fd);
        return err;
    }

    return (int32_t)fd;
}

int64_t wrath_hw_mdns_send(int32_t fd, const uint8_t *buf, uint64_t len) {
    hw_ignore_sigpipe();
    if (fd < 0) {
        return (int64_t)-EBADF;
    }
    if (len == 0) {
        return 0;
    }
    if (buf == NULL) {
        return (int64_t)-EINVAL;
    }
    if (len > WRATH_MDNS_MAX_DGRAM) {
        return (int64_t)-EMSGSIZE;
    }

    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_port = htons((uint16_t)WRATH_MDNS_PORT);
    if (inet_pton(AF_INET, WRATH_MDNS_GROUP, &dst.sin_addr) != 1) {
        return (int64_t)-EINVAL;
    }

    for (;;) {
        ssize_t n = sendto(fd, buf, (size_t)len, 0, (const struct sockaddr *)&dst, sizeof(dst));
        if (n >= 0) {
            return (int64_t)n;
        }
        if (errno == EINTR) {
            continue;
        }
        return (int64_t)hw_neg_errno(EIO);
    }
}

int64_t wrath_hw_mdns_recv(int32_t fd, uint8_t *buf, uint64_t cap, uint32_t timeout_ms) {
    if (fd < 0) {
        return (int64_t)-EBADF;
    }
    if (cap == 0) {
        return 0;
    }
    if (buf == NULL) {
        return (int64_t)-EINVAL;
    }

    size_t to_read = (size_t)(cap > WRATH_MDNS_MAX_DGRAM ? WRATH_MDNS_MAX_DGRAM : cap);
    uint64_t deadline = hw_deadline_ms(timeout_ms);

    for (;;) {
        int rem = hw_remaining_ms(deadline);
        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        int pr = poll(&pfd, 1, rem);
        if (pr < 0) {
            if (errno == EINTR) {
                continue;
            }
            return (int64_t)hw_neg_errno(EIO);
        }
        if (pr == 0) {
            return 0;
        }
        if (pfd.revents & POLLNVAL) {
            return (int64_t)-EBADF;
        }
        if ((pfd.revents & (POLLERR | POLLHUP)) && !(pfd.revents & POLLIN)) {
            return (int64_t)-EIO;
        }

        struct iovec iov;
        memset(&iov, 0, sizeof(iov));
        iov.iov_base = buf;
        iov.iov_len = to_read;
        struct msghdr msg;
        memset(&msg, 0, sizeof(msg));
        msg.msg_iov = &iov;
        msg.msg_iovlen = 1;
        ssize_t n = recvmsg(fd, &msg, 0);
#ifdef MSG_TRUNC
        if (n >= 0 && (msg.msg_flags & MSG_TRUNC) != 0) {
            return (int64_t)-EMSGSIZE;
        }
#endif
        if (n > 0) {
            return (int64_t)n;
        }
        if (n == 0) {
            return 0;
        }
        if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
            if (hw_remaining_ms(deadline) <= 0) {
                return 0;
            }
            continue;
        }
        return (int64_t)hw_neg_errno(EIO);
    }
}

int32_t wrath_hw_mdns_close(int32_t fd) {
    if (fd < 0) {
        return -EBADF;
    }
    if (close(fd) < 0) {
        return hw_neg_errno(EIO);
    }
    return 0;
}

uint32_t wrath_hw_mdns_local_ipv4(void) {
    int fd = hw_socket_cloexec(AF_INET, SOCK_DGRAM, 0, 0);
    if (fd < 0) {
        return 0u;
    }

    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_port = htons((uint16_t)53u);
    if (inet_pton(AF_INET, "192.0.2.1", &dst.sin_addr) != 1) {
        close(fd);
        return 0u;
    }
    if (connect(fd, (const struct sockaddr *)&dst, (socklen_t)sizeof(dst)) < 0) {
        close(fd);
        return 0u;
    }

    struct sockaddr_in local;
    memset(&local, 0, sizeof(local));
    socklen_t local_len = (socklen_t)sizeof(local);
    if (getsockname(fd, (struct sockaddr *)&local, &local_len) < 0
        || local_len < (socklen_t)sizeof(local)
        || local.sin_family != AF_INET) {
        close(fd);
        return 0u;
    }
    close(fd);

    uint32_t ip = (uint32_t)ntohl(local.sin_addr.s_addr);
    if ((ip >> 24u) == 127u) {
        return 0u;
    }
    return ip;
}

/* ---------- Bidirectional IPv4 UDP (bounded 64-slot handle table) ---------- */

typedef struct {
    int in_use;
    int refs;
    int closing;
    int fd;
    uint16_t local_port;
} WrathUdpSlot;

static pthread_mutex_t g_udp_mu = PTHREAD_MUTEX_INITIALIZER;
static WrathUdpSlot g_udp_slots[WRATH_UDP_MAX_SLOTS];

static int32_t hw_udp_acquire(int32_t handle, int *out_fd) {
    pthread_mutex_lock(&g_udp_mu);
    if (handle < 0 || handle >= WRATH_UDP_MAX_SLOTS) {
        pthread_mutex_unlock(&g_udp_mu);
        return -EBADF;
    }
    WrathUdpSlot *s = &g_udp_slots[handle];
    if (!s->in_use || s->closing || s->fd < 0) {
        pthread_mutex_unlock(&g_udp_mu);
        return -EBADF;
    }
    if (s->refs == INT_MAX) {
        pthread_mutex_unlock(&g_udp_mu);
        return -EAGAIN;
    }
    s->refs += 1;
    *out_fd = s->fd;
    pthread_mutex_unlock(&g_udp_mu);
    return 0;
}

static void hw_udp_release(int32_t handle) {
    int fd = -1;
    pthread_mutex_lock(&g_udp_mu);
    if (handle >= 0 && handle < WRATH_UDP_MAX_SLOTS) {
        WrathUdpSlot *s = &g_udp_slots[handle];
        if (s->refs > 0) {
            s->refs -= 1;
        }
        if (s->refs == 0 && s->closing) {
            fd = s->fd;
            s->in_use = 0;
            s->closing = 0;
            s->fd = -1;
            s->local_port = 0u;
        }
    }
    pthread_mutex_unlock(&g_udp_mu);
    if (fd >= 0) {
        (void)close(fd);
    }
}

static int hw_udp_is_closing(int32_t handle) {
    int closing = 1;
    pthread_mutex_lock(&g_udp_mu);
    if (handle >= 0 && handle < WRATH_UDP_MAX_SLOTS) {
        WrathUdpSlot *s = &g_udp_slots[handle];
        closing = (!s->in_use || s->closing || s->fd < 0) ? 1 : 0;
    }
    pthread_mutex_unlock(&g_udp_mu);
    return closing;
}

int32_t wrath_hw_udp_open(uint16_t bind_port, uint8_t broadcast) {
    hw_ignore_sigpipe();
    int fd = hw_socket_cloexec(AF_INET, SOCK_DGRAM, 0, 1);
    if (fd < 0) {
        return hw_neg_errno(EIO);
    }
    hw_set_nosigpipe(fd);

    if (broadcast != 0u) {
        int one = 1;
        if (setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &one, (socklen_t)sizeof(one)) < 0) {
            int32_t err = hw_neg_errno(EIO);
            (void)close(fd);
            return err;
        }
    }

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons(bind_port);
    if (bind(fd, (const struct sockaddr *)&addr, (socklen_t)sizeof(addr)) < 0) {
        int32_t err = hw_neg_errno(EIO);
        (void)close(fd);
        return err;
    }

    uint16_t local_port = bind_port;
    struct sockaddr_in bound;
    memset(&bound, 0, sizeof(bound));
    socklen_t bound_len = (socklen_t)sizeof(bound);
    if (getsockname(fd, (struct sockaddr *)&bound, &bound_len) == 0
        && bound_len >= (socklen_t)sizeof(bound)
        && bound.sin_family == AF_INET) {
        local_port = (uint16_t)ntohs(bound.sin_port);
    }

    int32_t handle = -1;
    pthread_mutex_lock(&g_udp_mu);
    for (int i = 0; i < WRATH_UDP_MAX_SLOTS; i++) {
        if (!g_udp_slots[i].in_use) {
            g_udp_slots[i].in_use = 1;
            g_udp_slots[i].refs = 0;
            g_udp_slots[i].closing = 0;
            g_udp_slots[i].fd = fd;
            g_udp_slots[i].local_port = local_port;
            handle = (int32_t)i;
            break;
        }
    }
    pthread_mutex_unlock(&g_udp_mu);

    if (handle < 0) {
        (void)close(fd);
        return -EMFILE;
    }
    return handle;
}

uint16_t wrath_hw_udp_local_port(int32_t handle) {
    uint16_t port = 0u;
    pthread_mutex_lock(&g_udp_mu);
    if (handle >= 0 && handle < WRATH_UDP_MAX_SLOTS) {
        WrathUdpSlot *s = &g_udp_slots[handle];
        if (s->in_use && !s->closing && s->fd >= 0) {
            port = s->local_port;
        }
    }
    pthread_mutex_unlock(&g_udp_mu);
    return port;
}

int32_t wrath_hw_udp_send(
    int32_t handle,
    const uint8_t *ip,
    uint64_t ip_len,
    uint16_t port,
    const uint8_t *data,
    uint64_t data_len
) {
    hw_ignore_sigpipe();
    if (port == 0u) {
        return -EINVAL;
    }
    char ip_buf[WRATH_UDP_MAX_IP];
    if (ip_len == 0 || !hw_copy_cstr(ip, ip_len, ip_buf, sizeof(ip_buf))) {
        return -EINVAL;
    }
    if (data_len > (uint64_t)WRATH_UDP_MAX_DGRAM) {
        return -EMSGSIZE;
    }
    if (data_len > 0 && data == NULL) {
        return -EINVAL;
    }

    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_port = htons(port);
    if (inet_pton(AF_INET, ip_buf, &dst.sin_addr) != 1) {
        return -EINVAL;
    }

    int fd = -1;
    int32_t acq = hw_udp_acquire(handle, &fd);
    if (acq < 0) {
        return acq;
    }
    if (data_len == 0) {
        hw_udp_release(handle);
        return 0;
    }

    int32_t result = 0;
    for (;;) {
        ssize_t n = sendto(fd, data, (size_t)data_len, 0, (const struct sockaddr *)&dst, (socklen_t)sizeof(dst));
        if (n >= 0) {
            result = (n > (ssize_t)INT32_MAX) ? -EOVERFLOW : (int32_t)n;
            break;
        }
        if (errno == EINTR) {
            continue;
        }
        result = hw_neg_errno(EIO);
        break;
    }

    hw_udp_release(handle);
    return result;
}

int32_t wrath_hw_udp_recv(
    int32_t handle,
    uint8_t *buf,
    uint64_t cap,
    uint8_t *ip_out,
    uint64_t ip_cap,
    uint16_t *port_out,
    uint32_t timeout_ms
) {
    if (ip_out != NULL && ip_cap > 0) {
        ip_out[0] = 0u;
    }
    if (port_out != NULL) {
        *port_out = 0u;
    }
    if (cap > 0 && buf == NULL) {
        return -EINVAL;
    }
    if (ip_cap > 0 && ip_out == NULL) {
        return -EINVAL;
    }
    if (timeout_ms > WRATH_UDP_MAX_RECV_TIMEOUT_MS) {
        timeout_ms = WRATH_UDP_MAX_RECV_TIMEOUT_MS;
    }

    int fd = -1;
    int32_t acq = hw_udp_acquire(handle, &fd);
    if (acq < 0) {
        return acq;
    }
    if (cap == 0) {
        hw_udp_release(handle);
        return 0;
    }

    size_t to_read = (size_t)(cap > (uint64_t)WRATH_UDP_MAX_DGRAM ? (uint64_t)WRATH_UDP_MAX_DGRAM : cap);
    uint64_t deadline = hw_deadline_ms(timeout_ms);
    int tried = 0;
    int32_t result = 0;

    for (;;) {
        if (hw_udp_is_closing(handle)) {
            result = -EBADF;
            break;
        }
        int rem = (timeout_ms == 0u) ? 0 : hw_remaining_ms(deadline);
        if (rem <= 0 && tried) {
            result = 0;
            break;
        }
        tried = 1;
        int slice = rem > WRATH_UDP_POLL_SLICE_MS ? WRATH_UDP_POLL_SLICE_MS : rem;

        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        int pr = poll(&pfd, 1, slice);
        if (pr < 0) {
            if (errno == EINTR) {
                continue;
            }
            result = hw_neg_errno(EIO);
            break;
        }
        if (pr == 0) {
            if (timeout_ms == 0u || hw_remaining_ms(deadline) <= 0) {
                result = 0;
                break;
            }
            continue;
        }
        if (pfd.revents & POLLNVAL) {
            result = -EBADF;
            break;
        }
        if ((pfd.revents & (POLLERR | POLLHUP)) && !(pfd.revents & POLLIN)) {
            result = -EIO;
            break;
        }

        struct sockaddr_in src;
        memset(&src, 0, sizeof(src));
        struct iovec iov;
        memset(&iov, 0, sizeof(iov));
        iov.iov_base = buf;
        iov.iov_len = to_read;
        struct msghdr msg;
        memset(&msg, 0, sizeof(msg));
        msg.msg_name = &src;
        msg.msg_namelen = (socklen_t)sizeof(src);
        msg.msg_iov = &iov;
        msg.msg_iovlen = 1;
        ssize_t n = recvmsg(fd, &msg, 0);
#ifdef MSG_TRUNC
        if (n >= 0 && (msg.msg_flags & MSG_TRUNC) != 0) {
            result = -EMSGSIZE;
            break;
        }
#endif
        socklen_t src_len = msg.msg_namelen;
        if (n > 0) {
            if (src_len >= (socklen_t)sizeof(src) && src.sin_family == AF_INET) {
                if (ip_out != NULL && ip_cap > 0) {
                    char addr_txt[INET_ADDRSTRLEN];
                    memset(addr_txt, 0, sizeof(addr_txt));
                    if (inet_ntop(AF_INET, &src.sin_addr, addr_txt, (socklen_t)sizeof(addr_txt)) != NULL) {
                        size_t alen = strlen(addr_txt);
                        size_t copy_n = ((uint64_t)alen < ip_cap - 1u) ? alen : (size_t)(ip_cap - 1u);
                        if (copy_n > 0) {
                            memcpy(ip_out, addr_txt, copy_n);
                        }
                        ip_out[copy_n] = 0u;
                    } else {
                        ip_out[0] = 0u;
                    }
                }
                if (port_out != NULL) {
                    *port_out = (uint16_t)ntohs(src.sin_port);
                }
            }
            result = (int32_t)n;
            break;
        }
        if (n == 0) {
            result = 0;
            break;
        }
        if (errno == EINTR) {
            continue;
        }
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            if (timeout_ms == 0u || hw_remaining_ms(deadline) <= 0) {
                result = 0;
                break;
            }
            continue;
        }
        result = hw_neg_errno(EIO);
        break;
    }

    hw_udp_release(handle);
    return result;
}

int32_t wrath_hw_udp_close(int32_t handle) {
    int fd = -1;

    pthread_mutex_lock(&g_udp_mu);
    if (handle < 0 || handle >= WRATH_UDP_MAX_SLOTS || !g_udp_slots[handle].in_use || g_udp_slots[handle].closing) {
        pthread_mutex_unlock(&g_udp_mu);
        return -EBADF;
    }
    WrathUdpSlot *s = &g_udp_slots[handle];
    s->closing = 1;
    if (s->refs > 0) {
        if (s->fd >= 0) {
            (void)shutdown(s->fd, SHUT_RDWR);
        }
        pthread_mutex_unlock(&g_udp_mu);
        return 0;
    }
    fd = s->fd;
    s->in_use = 0;
    s->closing = 0;
    s->fd = -1;
    s->local_port = 0u;
    pthread_mutex_unlock(&g_udp_mu);

    if (fd >= 0 && close(fd) < 0) {
        return hw_neg_errno(EIO);
    }
    return 0;
}

/* ---------- TLS 1.2 / 1.3 / mTLS / CA pin / SPKI SHA-256 ---------- */

static int hw_is_ip_literal(const char *s) {
    struct in_addr v4;
    struct in6_addr v6;
    if (inet_pton(AF_INET, s, &v4) == 1) {
        return 1;
    }
    if (inet_pton(AF_INET6, s, &v6) == 1) {
        return 1;
    }
    return 0;
}

/* RFC 6066 section 3 forbids literal IPv4/IPv6 addresses in TLS SNI. */
int32_t wrath_hw_tls_should_send_sni(const uint8_t *sni, uint64_t sni_len) {
    char sni_buf[WRATH_TLS_MAX_SNI];
    if (sni_len == 0 || !hw_copy_cstr(sni, sni_len, sni_buf, sizeof(sni_buf))) {
        return 0;
    }
    return hw_is_ip_literal(sni_buf) ? 0 : 1;
}

#if defined(__linux__) || defined(__APPLE__)

typedef struct {
    int in_use;
    int busy;
    int closing;
    int poisoned;
    int fd;
    SSL_CTX *ctx;
    SSL *ssl;
} WrathTlsSlot;

static pthread_mutex_t g_tls_mu = PTHREAD_MUTEX_INITIALIZER;
static WrathTlsSlot g_tls_slots[WRATH_TLS_MAX_SLOTS];
#ifdef __APPLE__
static pthread_once_t g_tls_ossl_once = PTHREAD_ONCE_INIT;
static void hw_tls_init_openssl_once(void) {
    /* Prevent OPENSSL_CONF or a compiled-in Homebrew openssl.cnf from loading providers or altering TLS policy. */
    (void)OPENSSL_init_ssl(OPENSSL_INIT_NO_LOAD_CONFIG, NULL);
}
#endif

static int hw_tls_wait_poll(int fd, int want_write, uint64_t deadline, int allow_zero) {
    int tried = 0;
    for (;;) {
        int rem = hw_remaining_ms(deadline);
        if (rem <= 0 && (!allow_zero || tried)) {
            return 0;
        }
        tried = 1;
        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = want_write ? POLLOUT : POLLIN;
        pfd.revents = 0;
        int pr = poll(&pfd, 1, rem);
        if (pr < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (pr == 0) {
            return 0;
        }
        if (pfd.revents & POLLNVAL) {
            return -1;
        }
        return 1;
    }
}

static void hw_tls_destroy_resources(SSL *ssl, SSL_CTX *ctx, int fd) {
    if (ssl != NULL) {
        (void)SSL_shutdown(ssl);
        SSL_free(ssl);
    }
    if (ctx != NULL) {
        SSL_CTX_free(ctx);
    }
    if (fd >= 0) {
        close(fd);
    }
}

static int hw_tls_acquire(int32_t handle, SSL **out_ssl, int *out_fd) {
    pthread_mutex_lock(&g_tls_mu);
    if (handle < 0 || handle >= WRATH_TLS_MAX_SLOTS) {
        pthread_mutex_unlock(&g_tls_mu);
        return WRATH_TLS_ERR_CLOSED;
    }
    WrathTlsSlot *s = &g_tls_slots[handle];
    if (!s->in_use || s->closing || s->ssl == NULL || s->fd < 0) {
        pthread_mutex_unlock(&g_tls_mu);
        return WRATH_TLS_ERR_CLOSED;
    }
    if (s->busy != 0 || s->poisoned != 0) {
        pthread_mutex_unlock(&g_tls_mu);
        return WRATH_TLS_ERR_IO;
    }
    s->busy = 1;
    *out_ssl = s->ssl;
    *out_fd = s->fd;
    pthread_mutex_unlock(&g_tls_mu);
    return 0;
}

static void hw_tls_release(int32_t handle, int poison) {
    SSL *ssl = NULL;
    SSL_CTX *ctx = NULL;
    int fd = -1;

    pthread_mutex_lock(&g_tls_mu);
    if (handle >= 0 && handle < WRATH_TLS_MAX_SLOTS) {
        WrathTlsSlot *s = &g_tls_slots[handle];
        if (poison != 0) {
            s->poisoned = 1;
        }
        s->busy = 0;
        if (s->closing) {
            ssl = s->ssl;
            ctx = s->ctx;
            fd = s->fd;
            s->in_use = 0;
            s->closing = 0;
            s->poisoned = 0;
            s->fd = -1;
            s->ctx = NULL;
            s->ssl = NULL;
        }
    }
    pthread_mutex_unlock(&g_tls_mu);

    if (ssl != NULL || ctx != NULL || fd >= 0) {
        hw_tls_destroy_resources(ssl, ctx, fd);
    }
}

typedef struct {
    unsigned char *ders[WRATH_TLS_MAX_PINNED_CERTS];
    size_t lens[WRATH_TLS_MAX_PINNED_CERTS];
    size_t count;
} WrathTlsPinnedCerts;

static void hw_tls_pinned_free(WrathTlsPinnedCerts *pinned) {
    if (pinned == NULL) {
        return;
    }
    for (size_t i = 0; i < pinned->count; ++i) {
        if (pinned->ders[i] != NULL) {
            OPENSSL_free(pinned->ders[i]);
            pinned->ders[i] = NULL;
        }
        pinned->lens[i] = 0;
    }
    pinned->count = 0;
}

static int hw_tls_load_ca_and_pinned(const char *ca_path, SSL_CTX *ctx, WrathTlsPinnedCerts *out) {
    memset(out, 0, sizeof(*out));
    X509_STORE *store = SSL_CTX_get_cert_store(ctx);
    if (store == NULL) {
        return 0;
    }
    int cafd = open(ca_path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (cafd < 0) {
        return 0;
    }
    struct stat st;
    if (fstat(cafd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 ||
        (uint64_t)st.st_size > (uint64_t)WRATH_TLS_MAX_CA_FILE_BYTES) {
        (void)close(cafd);
        return 0;
    }
    size_t expected_size = (size_t)st.st_size;
    size_t alloc_cap = expected_size + 1u;
    unsigned char *pem_buf = (unsigned char *)OPENSSL_malloc(alloc_cap);
    if (pem_buf == NULL) {
        (void)close(cafd);
        return 0;
    }
    size_t total = 0;
    int read_ok = 1;
    while (total < alloc_cap) {
        ssize_t n = read(cafd, pem_buf + total, alloc_cap - total);
        if (n > 0) {
            total += (size_t)n;
            continue;
        }
        if (n == 0) {
            break;
        }
        if (errno == EINTR) {
            continue;
        }
        read_ok = 0;
        break;
    }
    (void)close(cafd);
    if (!read_ok || total == 0 || total != expected_size) {
        OPENSSL_free(pem_buf);
        return 0;
    }

    BIO *bio = BIO_new_mem_buf(pem_buf, (int)total);
    if (bio == NULL) {
        OPENSSL_free(pem_buf);
        return 0;
    }

    int ok = 0;
    size_t cert_count = 0;
    while (cert_count < WRATH_TLS_MAX_CA_CERTS) {
        ERR_clear_error();
        X509 *x = PEM_read_bio_X509(bio, NULL, NULL, NULL);
        if (x == NULL) {
            unsigned long first_err = ERR_peek_error();
            unsigned long last_err = ERR_peek_last_error();
            ERR_clear_error();
            if (first_err == last_err &&
                ERR_GET_LIB(last_err) == ERR_LIB_PEM &&
                ERR_GET_REASON(last_err) == PEM_R_NO_START_LINE) {
                break;
            }
            goto done;
        }
        ERR_clear_error();
        if (X509_STORE_add_cert(store, x) != 1) {
            unsigned long add_err = ERR_peek_last_error();
            ERR_clear_error();
            if (!(ERR_GET_LIB(add_err) == ERR_LIB_X509 &&
                  ERR_GET_REASON(add_err) == X509_R_CERT_ALREADY_IN_HASH_TABLE)) {
                X509_free(x);
                goto done;
            }
        }
        if (out->count < WRATH_TLS_MAX_PINNED_CERTS) {
            unsigned char *der = NULL;
            int der_len = i2d_X509(x, &der);
            if (der_len <= 0 || der == NULL || (size_t)der_len > WRATH_TLS_MAX_CERT_DER) {
                if (der != NULL) {
                    OPENSSL_free(der);
                }
                X509_free(x);
                goto done;
            }
            out->ders[out->count] = der;
            out->lens[out->count] = (size_t)der_len;
            out->count++;
        }
        X509_free(x);
        cert_count++;
    }

    if (cert_count > 0) {
        ok = 1;
    }

done:
    (void)BIO_free(bio);
    OPENSSL_free(pem_buf);
    if (!ok) {
        hw_tls_pinned_free(out);
    }
    return ok;
}

static int hw_tls_pinned_matches(
    const WrathTlsPinnedCerts *pinned,
    const unsigned char *peer_der,
    size_t peer_len
) {
    if (peer_der == NULL || peer_len == 0) {
        return 0;
    }
    int matched = 0;
    for (size_t i = 0; i < pinned->count; ++i) {
        if (pinned->lens[i] == peer_len &&
            CRYPTO_memcmp(pinned->ders[i], peer_der, peer_len) == 0) {
            matched = 1;
        }
    }
    return matched;
}

static int wrath_hw_defer_verify_cb(int preverify_ok, X509_STORE_CTX *store_ctx) {
    (void)preverify_ok;
    (void)store_ctx;
    return 1;
}

int32_t wrath_hw_tls_available(void) {
    return 1;
}

int32_t wrath_hw_tls_connect_v2(
    const uint8_t *ip, uint64_t ip_len,
    uint16_t port,
    const uint8_t *sni, uint64_t sni_len,
    const uint8_t *ca_path, uint64_t ca_len,
    const uint8_t *cert_path, uint64_t cert_len,
    const uint8_t *key_path, uint64_t key_len,
    uint8_t insecure_pin_only,
    uint8_t min_version_minor,
    uint8_t *spki_out, uint64_t spki_cap,
    uint16_t *negotiated_minor_out,
    uint32_t timeout_ms
) {
    if (negotiated_minor_out != NULL) {
        *negotiated_minor_out = 0u;
    }
    int min_proto = 0;
    if (min_version_minor == 3u) {
        min_proto = TLS1_2_VERSION;
    } else if (min_version_minor == 4u) {
#ifdef TLS1_3_VERSION
        min_proto = TLS1_3_VERSION;
#else
        return WRATH_TLS_ERR_CTX_FAIL;
#endif
    } else {
        return WRATH_TLS_ERR_BAD_ARG;
    }
    char ip_buf[WRATH_TLS_MAX_IP];
    char sni_buf[WRATH_TLS_MAX_SNI];
    hw_ignore_sigpipe();
    char ca_buf[WRATH_TLS_MAX_PATH];
    char cert_buf[WRATH_TLS_MAX_PATH];
    char key_buf[WRATH_TLS_MAX_PATH];

    if (port == 0 || ip_len == 0) {
        return WRATH_TLS_ERR_BAD_ARG;
    }
    if ((cert_len > 0) != (key_len > 0)) {
        return WRATH_TLS_ERR_BAD_ARG;
    }
    if (spki_cap > 0 && spki_out == NULL) {
        return WRATH_TLS_ERR_BAD_ARG;
    }
    if (!hw_copy_cstr(ip, ip_len, ip_buf, sizeof(ip_buf)) ||
        !hw_copy_cstr(sni, sni_len, sni_buf, sizeof(sni_buf)) ||
        !hw_copy_cstr(ca_path, ca_len, ca_buf, sizeof(ca_buf)) ||
        !hw_copy_cstr(cert_path, cert_len, cert_buf, sizeof(cert_buf)) ||
        !hw_copy_cstr(key_path, key_len, key_buf, sizeof(key_buf))) {
        return WRATH_TLS_ERR_BAD_ARG;
    }

    struct sockaddr_storage ss;
    socklen_t ss_len = 0;
    int af = AF_UNSPEC;
    memset(&ss, 0, sizeof(ss));

    struct sockaddr_in *sin = (struct sockaddr_in *)&ss;
    if (inet_pton(AF_INET, ip_buf, &sin->sin_addr) == 1) {
        sin->sin_family = AF_INET;
        sin->sin_port = htons(port);
        af = AF_INET;
        ss_len = (socklen_t)sizeof(struct sockaddr_in);
    } else {
        struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)&ss;
        if (inet_pton(AF_INET6, ip_buf, &sin6->sin6_addr) == 1) {
            sin6->sin6_family = AF_INET6;
            sin6->sin6_port = htons(port);
            af = AF_INET6;
            ss_len = (socklen_t)sizeof(struct sockaddr_in6);
        } else {
            return WRATH_TLS_ERR_BAD_ARG;
        }
    }

    uint64_t deadline = hw_deadline_ms(timeout_ms);
    int fd = -1;
    SSL_CTX *ctx = NULL;
    SSL *ssl = NULL;
    WrathTlsPinnedCerts pinned;
    memset(&pinned, 0, sizeof(pinned));
    int32_t err = WRATH_TLS_ERR_IO;

    fd = hw_socket_cloexec(af, SOCK_STREAM, 0, 1);
    if (fd < 0) {
        err = WRATH_TLS_ERR_TCP_FAIL;
        goto fail;
    }
    hw_set_nosigpipe(fd);

    struct timeval tv;
    tv.tv_sec = (time_t)(timeout_ms / 1000u);
    tv.tv_usec = (suseconds_t)((timeout_ms % 1000u) * 1000u);
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    int cr = connect(fd, (const struct sockaddr *)&ss, ss_len);
    if (cr < 0) {
        if (errno != EINPROGRESS) {
            err = WRATH_TLS_ERR_TCP_FAIL;
            goto fail;
        }
        int wr = hw_tls_wait_poll(fd, 1, deadline, 0);
        if (wr == 0) {
            err = WRATH_TLS_ERR_TIMEOUT;
            goto fail;
        }
        if (wr < 0) {
            err = WRATH_TLS_ERR_TCP_FAIL;
            goto fail;
        }
        int so_err = 0;
        socklen_t so_len = (socklen_t)sizeof(so_err);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &so_len) < 0 || so_err != 0) {
            err = WRATH_TLS_ERR_TCP_FAIL;
            goto fail;
        }
    }

#ifdef __APPLE__
    (void)pthread_once(&g_tls_ossl_once, hw_tls_init_openssl_once);
#endif
    ctx = SSL_CTX_new(TLS_client_method());
    if (ctx == NULL) {
        err = WRATH_TLS_ERR_CTX_FAIL;
        goto fail;
    }
    if (SSL_CTX_set_min_proto_version(ctx, min_proto) != 1) {
        err = WRATH_TLS_ERR_CTX_FAIL;
        goto fail;
    }
    (void)SSL_CTX_set_mode(ctx, SSL_MODE_ENABLE_PARTIAL_WRITE);

    if (ca_len > 0) {
        if (!hw_tls_load_ca_and_pinned(ca_buf, ctx, &pinned)) {
            err = WRATH_TLS_ERR_CA_FAIL;
            goto fail;
        }
        /* Defer abort until after SSL_connect so pinned legacy/self-signed leaf certs can match DER. */
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, wrath_hw_defer_verify_cb);
    } else if (insecure_pin_only != 0) {
        SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
    } else {
#ifdef __APPLE__
        /* Load Apple's system root bundle directly so statically linked OpenSSL binaries work without Homebrew. */
        if (SSL_CTX_load_verify_locations(ctx, "/etc/ssl/cert.pem", NULL) != 1) {
            err = WRATH_TLS_ERR_CA_FAIL;
            goto fail;
        }
#else
        if (SSL_CTX_set_default_verify_paths(ctx) != 1) {
            err = WRATH_TLS_ERR_CA_FAIL;
            goto fail;
        }
#endif
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    }

    if (cert_len > 0 && key_len > 0) {
        if (SSL_CTX_use_certificate_chain_file(ctx, cert_buf) != 1 ||
            SSL_CTX_use_PrivateKey_file(ctx, key_buf, SSL_FILETYPE_PEM) != 1 ||
            SSL_CTX_check_private_key(ctx) != 1) {
            err = WRATH_TLS_ERR_CERT_FAIL;
            goto fail;
        }
    }

    ssl = SSL_new(ctx);
    if (ssl == NULL || SSL_set_fd(ssl, fd) != 1) {
        err = WRATH_TLS_ERR_CTX_FAIL;
        goto fail;
    }

    if (sni_len > 0) {
        int sni_is_ip = hw_is_ip_literal(sni_buf);
        /* RFC 6066 section 3 forbids literal IPv4/IPv6 addresses in TLS SNI. */
        if (!sni_is_ip && SSL_set_tlsext_host_name(ssl, sni_buf) != 1) {
            err = WRATH_TLS_ERR_SNI_FAIL;
            goto fail;
        }
        if (ca_len > 0 || insecure_pin_only == 0) {
            if (sni_is_ip) {
                /* Keep skipping IP-SAN verification for custom-CA IP targets (e.g. Hue/Lutron). */
                if (ca_len == 0 && X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(ssl), sni_buf) != 1) {
                    err = WRATH_TLS_ERR_SNI_FAIL;
                    goto fail;
                }
            } else if (SSL_set1_host(ssl, sni_buf) != 1) {
                err = WRATH_TLS_ERR_SNI_FAIL;
                goto fail;
            }
        }
    } else if (insecure_pin_only == 0 && ca_len == 0) {
        if (X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(ssl), ip_buf) != 1) {
            err = WRATH_TLS_ERR_SNI_FAIL;
            goto fail;
        }
    }

    for (;;) {
        ERR_clear_error();
        int hr = SSL_connect(ssl);
        if (hr == 1) {
            break;
        }
        int se = SSL_get_error(ssl, hr);
        if (se == SSL_ERROR_WANT_READ || se == SSL_ERROR_WANT_WRITE) {
            int wr = hw_tls_wait_poll(fd, se == SSL_ERROR_WANT_WRITE, deadline, 0);
            if (wr == 0) {
                err = WRATH_TLS_ERR_TIMEOUT;
                goto fail;
            }
            if (wr < 0) {
                err = WRATH_TLS_ERR_HANDSHAKE;
                goto fail;
            }
            continue;
        }
        if (se == SSL_ERROR_SYSCALL && errno == EINTR) {
            continue;
        }
        if (ca_len == 0 && insecure_pin_only == 0 && SSL_get_verify_result(ssl) != X509_V_OK) {
            err = WRATH_TLS_ERR_VERIFY;
            goto fail;
        }
        err = WRATH_TLS_ERR_HANDSHAKE;
        goto fail;
    }

    int neg_ver = SSL_version(ssl);
    uint16_t neg_minor = 0u;
    if (neg_ver == TLS1_2_VERSION) {
        neg_minor = 3u;
    }
#ifdef TLS1_3_VERSION
    else if (neg_ver == TLS1_3_VERSION) {
        neg_minor = 4u;
    }
#endif
    else if (neg_ver > TLS1_2_VERSION && (neg_ver & 0xFF00) == 0x0300) {
        neg_minor = (uint16_t)(neg_ver & 0xFF);
    }
    if (neg_minor < (uint16_t)min_version_minor) {
        err = WRATH_TLS_ERR_HANDSHAKE;
        goto fail;
    }

    X509 *cert = SSL_get1_peer_certificate(ssl);
    if (cert == NULL) {
        err = WRATH_TLS_ERR_VERIFY;
        goto fail;
    }
    if (ca_len > 0) {
        unsigned char *peer_der = NULL;
        int peer_len = i2d_X509(cert, &peer_der);
        if (peer_len <= 0 || peer_der == NULL) {
            if (peer_der != NULL) {
                OPENSSL_free(peer_der);
            }
            X509_free(cert);
            err = WRATH_TLS_ERR_VERIFY;
            goto fail;
        }
        int exact_pin_match = hw_tls_pinned_matches(&pinned, peer_der, (size_t)peer_len);
        OPENSSL_free(peer_der);
        hw_tls_pinned_free(&pinned);
        long vres = SSL_get_verify_result(ssl);
        if (exact_pin_match != 1 && vres != X509_V_OK) {
            X509_free(cert);
            err = WRATH_TLS_ERR_VERIFY;
            goto fail;
        }
    } else if (insecure_pin_only == 0) {
        if (SSL_get_verify_result(ssl) != X509_V_OK) {
            X509_free(cert);
            err = WRATH_TLS_ERR_VERIFY;
            goto fail;
        }
    }
    if (spki_out != NULL && spki_cap >= (uint64_t)SHA256_DIGEST_LENGTH) {
        X509_PUBKEY *pubkey = X509_get_X509_PUBKEY(cert);
        unsigned char *der = NULL;
        int der_len = (pubkey != NULL) ? i2d_X509_PUBKEY(pubkey, &der) : -1;
        if (der_len <= 0 || der == NULL) {
            if (der != NULL) {
                OPENSSL_free(der);
            }
            X509_free(cert);
            err = WRATH_TLS_ERR_SPKI_FAIL;
            goto fail;
        }
        unsigned char digest[SHA256_DIGEST_LENGTH];
        if (SHA256(der, (size_t)der_len, digest) == NULL) {
            OPENSSL_free(der);
            X509_free(cert);
            err = WRATH_TLS_ERR_SPKI_FAIL;
            goto fail;
        }
        memcpy(spki_out, digest, SHA256_DIGEST_LENGTH);
        OPENSSL_free(der);
    }
    X509_free(cert);

    pthread_mutex_lock(&g_tls_mu);
    int32_t slot = -1;
    for (int32_t i = 0; i < WRATH_TLS_MAX_SLOTS; ++i) {
        if (!g_tls_slots[i].in_use) {
            g_tls_slots[i].in_use = 1;
            g_tls_slots[i].busy = 0;
            g_tls_slots[i].closing = 0;
            g_tls_slots[i].poisoned = 0;
            g_tls_slots[i].fd = fd;
            g_tls_slots[i].ctx = ctx;
            g_tls_slots[i].ssl = ssl;
            slot = i;
            break;
        }
    }
    pthread_mutex_unlock(&g_tls_mu);

    if (slot < 0) {
        err = WRATH_TLS_ERR_TABLE_FULL;
        goto fail;
    }
    if (negotiated_minor_out != NULL) {
        *negotiated_minor_out = neg_minor;
    }
    return slot;

fail:
    hw_tls_pinned_free(&pinned);
    if (ssl != NULL) {
        SSL_free(ssl);
    }
    if (ctx != NULL) {
        SSL_CTX_free(ctx);
    }
    if (fd >= 0) {
        close(fd);
    }
    return err;
}

int64_t wrath_hw_tls_write(int32_t handle, const uint8_t *buf, uint64_t len, uint32_t timeout_ms) {
    hw_ignore_sigpipe();
    if (len == 0) {
        return 0;
    }
    if (buf == NULL || len > (uint64_t)INT64_MAX) {
        return WRATH_TLS_ERR_BAD_ARG;
    }

    SSL *ssl = NULL;
    int fd = -1;
    int acq = hw_tls_acquire(handle, &ssl, &fd);
    if (acq < 0) {
        return (int64_t)acq;
    }

    uint64_t deadline = hw_deadline_ms(timeout_ms);
    uint64_t written = 0;
    int64_t result = 0;
    int poison = 0;

    while (written < len) {
        uint64_t left = len - written;
        int chunk = (int)(left > WRATH_TLS_MAX_WRITE_CHUNK ? WRATH_TLS_MAX_WRITE_CHUNK : left);
        ERR_clear_error();
        int n = SSL_write(ssl, buf + written, chunk);
        if (n > 0) {
            written += (uint64_t)n;
            continue;
        }
        int se = SSL_get_error(ssl, n);
        if (se == SSL_ERROR_WANT_READ || se == SSL_ERROR_WANT_WRITE) {
            int wr = hw_tls_wait_poll(fd, se == SSL_ERROR_WANT_WRITE, deadline, 0);
            if (wr == 0) {
                poison = 1;
                result = WRATH_TLS_ERR_TIMEOUT;
                goto done;
            }
            if (wr < 0) {
                poison = 1;
                result = WRATH_TLS_ERR_IO;
                goto done;
            }
            continue;
        }
        if (se == SSL_ERROR_ZERO_RETURN) {
            result = written > 0 ? (int64_t)written : WRATH_TLS_ERR_EOF;
            goto done;
        }
        if (se == SSL_ERROR_SYSCALL && errno == EINTR) {
            continue;
        }
        poison = 1;
        result = WRATH_TLS_ERR_IO;
        goto done;
    }
    result = (int64_t)written;

done:
    hw_tls_release(handle, poison);
    return result;
}

int64_t wrath_hw_tls_read(int32_t handle, uint8_t *buf, uint64_t cap, uint32_t timeout_ms) {
    hw_ignore_sigpipe();
    if (cap == 0) {
        return 0;
    }
    if (buf == NULL) {
        return WRATH_TLS_ERR_BAD_ARG;
    }

    SSL *ssl = NULL;
    int fd = -1;
    int acq = hw_tls_acquire(handle, &ssl, &fd);
    if (acq < 0) {
        return (int64_t)acq;
    }

    int to_read = (int)(cap > WRATH_TLS_MAX_READ_CHUNK ? WRATH_TLS_MAX_READ_CHUNK : cap);
    uint64_t deadline = hw_deadline_ms(timeout_ms);
    int64_t result = 0;
    int poison = 0;

    if (SSL_pending(ssl) <= 0) {
        int wr = hw_tls_wait_poll(fd, 0, deadline, 1);
        if (wr == 0) {
            result = 0;
            goto done;
        }
        if (wr < 0) {
            result = WRATH_TLS_ERR_IO;
            goto done;
        }
    }

    for (;;) {
        ERR_clear_error();
        int n = SSL_read(ssl, buf, to_read);
        if (n > 0) {
            result = (int64_t)n;
            goto done;
        }
        int se = SSL_get_error(ssl, n);
        if (se == SSL_ERROR_ZERO_RETURN) {
            result = WRATH_TLS_ERR_EOF;
            goto done;
        }
        if (se == SSL_ERROR_WANT_READ || se == SSL_ERROR_WANT_WRITE) {
            int wr = hw_tls_wait_poll(fd, se == SSL_ERROR_WANT_WRITE, deadline, 0);
            if (wr == 0) {
                if (se == SSL_ERROR_WANT_WRITE) {
                    poison = 1;
                    result = WRATH_TLS_ERR_IO;
                } else {
                    result = 0;
                }
                goto done;
            }
            if (wr < 0) {
                poison = 1;
                result = WRATH_TLS_ERR_IO;
                goto done;
            }
            continue;
        }
        if (se == SSL_ERROR_SYSCALL && errno == EINTR) {
            continue;
        }
        if (se == SSL_ERROR_SYSCALL && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            int wr = hw_tls_wait_poll(fd, 0, deadline, 0);
            if (wr == 0) {
                result = 0;
                goto done;
            }
            if (wr < 0) {
                result = WRATH_TLS_ERR_IO;
                goto done;
            }
            continue;
        }
        result = WRATH_TLS_ERR_IO;
        goto done;
    }

done:
    hw_tls_release(handle, poison);
    return result;
}

int32_t wrath_hw_tls_close(int32_t handle) {
    SSL *ssl = NULL;
    hw_ignore_sigpipe();
    SSL_CTX *ctx = NULL;
    int fd = -1;

    pthread_mutex_lock(&g_tls_mu);
    if (handle < 0 || handle >= WRATH_TLS_MAX_SLOTS || !g_tls_slots[handle].in_use || g_tls_slots[handle].closing) {
        pthread_mutex_unlock(&g_tls_mu);
        return WRATH_TLS_ERR_CLOSED;
    }
    WrathTlsSlot *s = &g_tls_slots[handle];
    s->closing = 1;
    if (s->busy != 0) {
        if (s->fd >= 0) {
            (void)shutdown(s->fd, SHUT_RDWR);
        }
        pthread_mutex_unlock(&g_tls_mu);
        return 0;
    }
    ssl = s->ssl;
    ctx = s->ctx;
    fd = s->fd;
    s->in_use = 0;
    s->closing = 0;
    s->poisoned = 0;
    s->fd = -1;
    s->ctx = NULL;
    s->ssl = NULL;
    pthread_mutex_unlock(&g_tls_mu);

    hw_tls_destroy_resources(ssl, ctx, fd);
    return 0;
}

/* ---------- OpenSSL EVP AES-128-CBC + PKCS#7 (Linux + macOS) ---------- */

static void hw_crypto_ctx_free(EVP_CIPHER_CTX *ctx) {
    if (ctx != NULL) {
        (void)EVP_CIPHER_CTX_reset(ctx);
        EVP_CIPHER_CTX_free(ctx);
    }
}

int64_t wrath_hw_aes128_cbc_encrypt(
    const uint8_t *key, uint64_t key_len,
    const uint8_t *iv, uint64_t iv_len,
    const uint8_t *plaintext, uint64_t plaintext_len,
    uint8_t *out, uint64_t out_cap
) {
    if (key == NULL || key_len != (uint64_t)WRATH_AES128_KEY_LEN) {
        return (int64_t)WRATH_CRYPTO_ERR_BAD_ARG;
    }
    if (iv == NULL || iv_len != (uint64_t)WRATH_AES128_IV_LEN) {
        return (int64_t)WRATH_CRYPTO_ERR_BAD_ARG;
    }
    if (plaintext_len > (uint64_t)WRATH_CRYPTO_MAX_INPUT_BYTES
        || plaintext_len > (uint64_t)(INT_MAX - (int)WRATH_AES_BLOCK_LEN)) {
        return (int64_t)WRATH_CRYPTO_ERR_BAD_ARG;
    }
    if (plaintext_len > 0u && plaintext == NULL) {
        return (int64_t)WRATH_CRYPTO_ERR_BAD_ARG;
    }

    uint64_t pad_len = (uint64_t)WRATH_AES_BLOCK_LEN
        - (plaintext_len % (uint64_t)WRATH_AES_BLOCK_LEN);
    uint64_t need = plaintext_len + pad_len;
    if (out_cap < need) {
        return (int64_t)WRATH_CRYPTO_ERR_BUF_TOO_SMALL;
    }
    if (out == NULL) {
        return (int64_t)WRATH_CRYPTO_ERR_BAD_ARG;
    }

#ifdef __APPLE__
    (void)pthread_once(&g_tls_ossl_once, hw_tls_init_openssl_once);
#endif
    ERR_clear_error();

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (ctx == NULL) {
        ERR_clear_error();
        return (int64_t)WRATH_CRYPTO_ERR_CIPHER;
    }
    if (EVP_EncryptInit_ex(ctx, EVP_aes_128_cbc(), NULL, key, iv) != 1
        || EVP_CIPHER_CTX_set_padding(ctx, 1) != 1) {
        ERR_clear_error();
        hw_crypto_ctx_free(ctx);
        return (int64_t)WRATH_CRYPTO_ERR_CIPHER;
    }

    int len1 = 0;
    if (plaintext_len > 0u) {
        if (EVP_EncryptUpdate(ctx, out, &len1, plaintext, (int)plaintext_len) != 1
            || len1 < 0
            || (uint64_t)len1 > need - (uint64_t)WRATH_AES_BLOCK_LEN) {
            OPENSSL_cleanse(out, (size_t)need);
            ERR_clear_error();
            hw_crypto_ctx_free(ctx);
            return (int64_t)WRATH_CRYPTO_ERR_CIPHER;
        }
    }

    int len2 = 0;
    if (EVP_EncryptFinal_ex(ctx, out + len1, &len2) != 1 || len2 < 0) {
        OPENSSL_cleanse(out, (size_t)need);
        ERR_clear_error();
        hw_crypto_ctx_free(ctx);
        return (int64_t)WRATH_CRYPTO_ERR_CIPHER;
    }

    uint64_t total = (uint64_t)len1 + (uint64_t)len2;
    if (total != need) {
        OPENSSL_cleanse(out, (size_t)need);
        ERR_clear_error();
        hw_crypto_ctx_free(ctx);
        return (int64_t)WRATH_CRYPTO_ERR_CIPHER;
    }

    hw_crypto_ctx_free(ctx);
    return (int64_t)total;
}

#define WRATH_CRYPTO_FAIL_NONE 0
#define WRATH_CRYPTO_FAIL_ALLOC 1
#define WRATH_CRYPTO_FAIL_INIT 2

static int64_t hw_aes128_cbc_decrypt_impl(
    const uint8_t *key, uint64_t key_len,
    const uint8_t *iv, uint64_t iv_len,
    const uint8_t *ciphertext, uint64_t ciphertext_len,
    uint8_t *out, uint64_t out_cap,
    int32_t fail_stage
) {
    EVP_CIPHER_CTX *ctx = NULL;
    int64_t err = (int64_t)WRATH_CRYPTO_ERR_BAD_ARG;
    int clear_err = 0;

    if (fail_stage != WRATH_CRYPTO_FAIL_NONE
        && fail_stage != WRATH_CRYPTO_FAIL_ALLOC
        && fail_stage != WRATH_CRYPTO_FAIL_INIT) {
        goto fail;
    }
    if (key == NULL || key_len != (uint64_t)WRATH_AES128_KEY_LEN) {
        goto fail;
    }
    if (iv == NULL || iv_len != (uint64_t)WRATH_AES128_IV_LEN) {
        goto fail;
    }
    uint64_t max_ct = (uint64_t)WRATH_CRYPTO_MAX_INPUT_BYTES + (uint64_t)WRATH_AES_BLOCK_LEN;
    if (ciphertext_len == 0u
        || (ciphertext_len % (uint64_t)WRATH_AES_BLOCK_LEN) != 0u
        || ciphertext_len > max_ct
        || ciphertext_len > (uint64_t)INT_MAX) {
        goto fail;
    }
    if (ciphertext == NULL) {
        goto fail;
    }
    if (out_cap < ciphertext_len) {
        err = (int64_t)WRATH_CRYPTO_ERR_BUF_TOO_SMALL;
        goto fail;
    }
    if (out == NULL) {
        goto fail;
    }

#ifdef __APPLE__
    (void)pthread_once(&g_tls_ossl_once, hw_tls_init_openssl_once);
#endif
    ERR_clear_error();
    clear_err = 1;
    err = (int64_t)WRATH_CRYPTO_ERR_CIPHER;

    ctx = (fail_stage == WRATH_CRYPTO_FAIL_ALLOC) ? NULL : EVP_CIPHER_CTX_new();
    if (ctx == NULL) {
        goto fail;
    }
    const EVP_CIPHER *cipher = (fail_stage == WRATH_CRYPTO_FAIL_INIT) ? NULL : EVP_aes_128_cbc();
    if (EVP_DecryptInit_ex(ctx, cipher, NULL, key, iv) != 1
        || EVP_CIPHER_CTX_set_padding(ctx, 1) != 1) {
        goto fail;
    }

    int len1 = 0;
    if (EVP_DecryptUpdate(ctx, out, &len1, ciphertext, (int)ciphertext_len) != 1
        || len1 < 0
        || (uint64_t)len1 > ciphertext_len - (uint64_t)WRATH_AES_BLOCK_LEN) {
        goto fail;
    }

    int len2 = 0;
    if (EVP_DecryptFinal_ex(ctx, out + len1, &len2) != 1 || len2 < 0) {
        err = (int64_t)WRATH_CRYPTO_ERR_BAD_PADDING;
        goto fail;
    }

    uint64_t total = (uint64_t)len1 + (uint64_t)len2;
    if (total >= ciphertext_len) {
        goto fail;
    }

    OPENSSL_cleanse(out + total, (size_t)(ciphertext_len - total));
    hw_crypto_ctx_free(ctx);
    return (int64_t)total;

fail:
    if (out != NULL && out_cap > 0u) {
        OPENSSL_cleanse(out, (size_t)out_cap);
    }
    if (clear_err) {
        ERR_clear_error();
    }
    hw_crypto_ctx_free(ctx);
    return err;
}

int64_t wrath_hw_aes128_cbc_decrypt(
    const uint8_t *key, uint64_t key_len,
    const uint8_t *iv, uint64_t iv_len,
    const uint8_t *ciphertext, uint64_t ciphertext_len,
    uint8_t *out, uint64_t out_cap
) {
    return hw_aes128_cbc_decrypt_impl(
        key, key_len,
        iv, iv_len,
        ciphertext, ciphertext_len,
        out, out_cap,
        WRATH_CRYPTO_FAIL_NONE
    );
}

int64_t wrath_hw_aes128_cbc_decrypt_fail_stage_for_test(
    const uint8_t *key, uint64_t key_len,
    const uint8_t *iv, uint64_t iv_len,
    const uint8_t *ciphertext, uint64_t ciphertext_len,
    uint8_t *out, uint64_t out_cap,
    int32_t fail_stage
) {
    return hw_aes128_cbc_decrypt_impl(
        key, key_len,
        iv, iv_len,
        ciphertext, ciphertext_len,
        out, out_cap,
        fail_stage
    );
}

#else

int32_t wrath_hw_tls_available(void) {
    return 0;
}

int32_t wrath_hw_tls_connect_v2(
    const uint8_t *ip, uint64_t ip_len,
    uint16_t port,
    const uint8_t *sni, uint64_t sni_len,
    const uint8_t *ca_path, uint64_t ca_len,
    const uint8_t *cert_path, uint64_t cert_len,
    const uint8_t *key_path, uint64_t key_len,
    uint8_t insecure_pin_only,
    uint8_t min_version_minor,
    uint8_t *spki_out, uint64_t spki_cap,
    uint16_t *negotiated_minor_out,
    uint32_t timeout_ms
) {
    if (negotiated_minor_out != NULL) {
        *negotiated_minor_out = 0u;
    }
    (void)ip;
    (void)ip_len;
    (void)port;
    (void)sni;
    (void)sni_len;
    (void)ca_path;
    (void)ca_len;
    (void)cert_path;
    (void)cert_len;
    (void)key_path;
    (void)key_len;
    (void)insecure_pin_only;
    (void)min_version_minor;
    (void)spki_out;
    (void)spki_cap;
    (void)timeout_ms;
    return -ENOSYS;
}

int64_t wrath_hw_tls_write(int32_t handle, const uint8_t *buf, uint64_t len, uint32_t timeout_ms) {
    (void)handle;
    (void)buf;
    (void)len;
    (void)timeout_ms;
    return (int64_t)-ENOSYS;
}

int64_t wrath_hw_tls_read(int32_t handle, uint8_t *buf, uint64_t cap, uint32_t timeout_ms) {
    (void)handle;
    (void)buf;
    (void)cap;
    (void)timeout_ms;
    return (int64_t)-ENOSYS;
}

int32_t wrath_hw_tls_close(int32_t handle) {
    (void)handle;
    return -ENOSYS;
}

int64_t wrath_hw_aes128_cbc_encrypt(
    const uint8_t *key, uint64_t key_len,
    const uint8_t *iv, uint64_t iv_len,
    const uint8_t *plaintext, uint64_t plaintext_len,
    uint8_t *out, uint64_t out_cap
) {
    (void)key;
    (void)key_len;
    (void)iv;
    (void)iv_len;
    (void)plaintext;
    (void)plaintext_len;
    (void)out;
    (void)out_cap;
    return (int64_t)-ENOSYS;
}

int64_t wrath_hw_aes128_cbc_decrypt(
    const uint8_t *key, uint64_t key_len,
    const uint8_t *iv, uint64_t iv_len,
    const uint8_t *ciphertext, uint64_t ciphertext_len,
    uint8_t *out, uint64_t out_cap
) {
    (void)key;
    (void)key_len;
    (void)iv;
    (void)iv_len;
    (void)ciphertext;
    (void)ciphertext_len;
    (void)out;
    (void)out_cap;
    return (int64_t)-ENOSYS;
}

int64_t wrath_hw_aes128_cbc_decrypt_fail_stage_for_test(
    const uint8_t *key, uint64_t key_len,
    const uint8_t *iv, uint64_t iv_len,
    const uint8_t *ciphertext, uint64_t ciphertext_len,
    uint8_t *out, uint64_t out_cap,
    int32_t fail_stage
) {
    (void)key;
    (void)key_len;
    (void)iv;
    (void)iv_len;
    (void)ciphertext;
    (void)ciphertext_len;
    (void)out;
    (void)out_cap;
    (void)fail_stage;
    return (int64_t)-ENOSYS;
}

#endif

int32_t wrath_hw_tls_connect(
    const uint8_t *ip, uint64_t ip_len,
    uint16_t port,
    const uint8_t *sni, uint64_t sni_len,
    const uint8_t *ca_path, uint64_t ca_len,
    const uint8_t *cert_path, uint64_t cert_len,
    const uint8_t *key_path, uint64_t key_len,
    uint8_t insecure_pin_only,
    uint8_t *spki_out, uint64_t spki_cap,
    uint32_t timeout_ms
) {
    return wrath_hw_tls_connect_v2(
        ip, ip_len,
        port,
        sni, sni_len,
        ca_path, ca_len,
        cert_path, cert_len,
        key_path, key_len,
        insecure_pin_only,
        3u,
        spki_out, spki_cap,
        NULL,
        timeout_ms
    );
}

/* ---------- Socket peer IPv4/IPv6 bucket lookup (Linux + macOS) ---------- */

uint32_t wrath_hw_socket_peer_ipv4(int32_t fd) {
    if (fd < 0) {
        return 0u;
    }
    struct sockaddr_storage ss;
    memset(&ss, 0, sizeof(ss));
    socklen_t ss_len = (socklen_t)sizeof(ss);
    if (getpeername((int)fd, (struct sockaddr *)&ss, &ss_len) != 0) {
        return 0u;
    }
    if (ss.ss_family == AF_INET) {
        if (ss_len < (socklen_t)sizeof(struct sockaddr_in)) {
            return 0u;
        }
        struct sockaddr_in sin;
        memcpy(&sin, &ss, sizeof(sin));
        uint32_t ip = (uint32_t)ntohl(sin.sin_addr.s_addr);
        return ip == (uint32_t)INADDR_ANY ? 0u : ip;
    }
    if (ss.ss_family == AF_INET6) {
        if (ss_len < (socklen_t)sizeof(struct sockaddr_in6)) {
            return 0u;
        }
        struct sockaddr_in6 sin6;
        memcpy(&sin6, &ss, sizeof(sin6));
        if (IN6_IS_ADDR_LOOPBACK(&sin6.sin6_addr)) {
            return 0x7f000001u;
        }
        const uint8_t *b = sin6.sin6_addr.s6_addr;
        if (IN6_IS_ADDR_V4MAPPED(&sin6.sin6_addr)) {
            uint32_t ip = ((uint32_t)b[12] << 24u)
                | ((uint32_t)b[13] << 16u)
                | ((uint32_t)b[14] << 8u)
                | (uint32_t)b[15];
            return ip == (uint32_t)INADDR_ANY ? 0u : ip;
        }
        uint32_t h = 2166136261u;
        for (size_t i = 0u; i < 16u; i++) {
            h ^= (uint32_t)b[i];
            h *= 16777619u;
        }
        if (h == 0u || (h >> 24u) == 127u) {
            h ^= 0x0a000001u;
        }
        return h;
    }
    return 0u;
}
