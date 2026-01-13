package com.aurora.security.model;

import java.time.Instant;
import java.util.Objects;

public record ActiveHost(String ip, String hostname, long rttMillis, Instant discoveredAt) {

    public String getIp() { return ip; }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (o == null || getClass() != o.getClass()) return false;
        ActiveHost that = (ActiveHost) o;
        return Objects.equals(ip, that.ip);
    }

    @Override
    public int hashCode() {
        return Objects.hash(ip);
    }

    @Override
    public String toString() {
        return ip + (hostname != null && !hostname.isBlank() ? (" (" + hostname + ")") : "") +
                " - " + rttMillis + "ms";
    }
}
