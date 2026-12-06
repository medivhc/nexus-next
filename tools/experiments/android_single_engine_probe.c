// Disposable AOSP SOCKS5 probe. TCP and UDP payloads, not just greeting.
#define _POSIX_C_SOURCE 200809L
#include <arpa/inet.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

static const char payload[] = "nexus-android-fixed";
static unsigned char target[4];
static unsigned short target_port;

static int transfer(int fd, void *buf, size_t n, int writing) {
    size_t pos = 0;
    while (pos < n) {
        ssize_t count = writing ? send(fd, (char *)buf + pos, n - pos, MSG_NOSIGNAL)
                                : recv(fd, (char *)buf + pos, n - pos, 0);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) return -1;
        pos += (size_t)count;
    }
    return 0;
}

static int bounded_socket(int type) {
    int fd = socket(AF_INET, type, 0);
    struct timeval timeout = {2, 0};
    if (fd < 0) return -1;
    if (setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) ||
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout))) {
        close(fd);
        return -1;
    }
    return fd;
}

static void dest(unsigned char *at) {
    at[0] = 1;
    memcpy(at + 1, target, 4);
    at[5] = (unsigned char)(target_port >> 8);
    at[6] = (unsigned char)target_port;
}

static int check_direct(int udp) {
    int fd = bounded_socket(udp ? SOCK_DGRAM : SOCK_STREAM);
    if (fd < 0) return 2;
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_port = htons(target_port)};
    memcpy(&addr.sin_addr.s_addr, target, sizeof(target));
    int rc = 2;
    if (!connect(fd, (struct sockaddr *)&addr, sizeof(addr))) {
        char sent[sizeof(payload)], answer[sizeof(payload) + 1] = {0};
        memcpy(sent, payload, sizeof(sent));
        if (udp) {
            if (send(fd, sent, sizeof(sent) - 1, MSG_NOSIGNAL) != (ssize_t)sizeof(sent) - 1 ||
                recv(fd, answer, sizeof(answer), 0) != (ssize_t)sizeof(sent)) goto done;
        } else {
            if (transfer(fd, sent, sizeof(sent) - 1, 1) ||
                transfer(fd, answer, sizeof(sent), 0)) goto done;
        }
        if (answer[0] == 'D' && !memcmp(answer + 1, payload, sizeof(payload) - 1)) {
            puts("D");
            rc = 0;
        }
    }
done:
    close(fd);
    return rc;
}

int main(int argc, char **argv) {
    if (argc != 5 || inet_pton(AF_INET, argv[3], target) != 1) return 2;
    int direct = strncmp(argv[1], "direct-", 7) == 0;
    const char *protocol = argv[1] + (direct ? 7 : 0);
    int udp = strcmp(protocol, "udp") == 0;
    if (!udp && strcmp(protocol, "tcp") != 0) return 2;
    int listen = atoi(argv[2]), port = atoi(argv[4]);
    if (listen < 1 || listen > 65535 || port < 1 || port > 65535) return 2;
    target_port = (unsigned short)port;
    if (direct) return check_direct(udp);
    int rc = 2, fd = bounded_socket(SOCK_STREAM), datagram = -1;
    struct sockaddr_in listener = {.sin_family = AF_INET, .sin_port = htons((unsigned short)listen),
                                   .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    if (fd < 0 || connect(fd, (struct sockaddr *)&listener, sizeof(listener)) != 0) goto cleanup;
    unsigned char hello[] = {5, 1, 0}, reply[10] = {0};
    if (transfer(fd, hello, sizeof(hello), 1) || transfer(fd, reply, 2, 0) ||
        reply[0] != 5 || reply[1] != 0) goto cleanup;
    unsigned char req[10] = {5, udp ? 3 : 1, 0, 1};
    if (!udp) dest(req + 3);
    if (transfer(fd, req, sizeof(req), 1)) goto cleanup;
    // Exit 3 is a transport-level rejection after a real SOCKS command.
    rc = 3;
    if (transfer(fd, reply, 4, 0)) goto cleanup;
    if (reply[0] != 5 || reply[2] != 0) { rc = 2; goto cleanup; }
    if (reply[1] != 0) goto cleanup;
    rc = 2;
    if (reply[3] != 1 || transfer(fd, reply + 4, 6, 0)) goto cleanup;
    unsigned char wire[256] = {0};
    ssize_t size = 0;
    if (!udp) {
        rc = 3;
        char sendbuf[sizeof(payload)];
        memcpy(sendbuf, payload, sizeof(payload));
        if (transfer(fd, sendbuf, sizeof(payload) - 1, 1) ||
            transfer(fd, wire, sizeof(payload), 0)) goto cleanup;
        size = sizeof(payload);
    } else {
        // The UDP association must point to this same engine's loopback.
        static const unsigned char localhost[] = {127, 0, 0, 1};
        if (memcmp(reply + 4, localhost, sizeof(localhost))) goto cleanup;
        datagram = bounded_socket(SOCK_DGRAM);
        struct sockaddr_in bound = {.sin_family = AF_INET};
        memcpy(&bound.sin_addr.s_addr, reply + 4, 4);
        memcpy(&bound.sin_port, reply + 8, 2);
        if (datagram < 0 || !bound.sin_port ||
            connect(datagram, (struct sockaddr *)&bound, sizeof(bound))) goto cleanup;
        unsigned char packet[10 + sizeof(payload) - 1] = {0};
        dest(packet + 3);
        memcpy(packet + 10, payload, sizeof(payload) - 1);
        rc = 3;
        if (send(datagram, packet, sizeof(packet), 0) != (ssize_t)sizeof(packet)) goto cleanup;
        size = recv(datagram, wire, sizeof(wire), 0);
        if (size < 0) goto cleanup;
        rc = 2;
        if (size < 10 || memcmp(wire, packet, 10)) goto cleanup;
        size -= 10;
        memmove(wire, wire + 10, (size_t)size);
    }
    rc = 2;
    if (size != (ssize_t)sizeof(payload) || memcmp(wire + 1, payload, sizeof(payload) - 1))
        goto cleanup;
    printf("%c\n", wire[0]);
    rc = 0;
cleanup:
    if (fd >= 0) close(fd);
    if (datagram >= 0) close(datagram);
    return rc;
}
