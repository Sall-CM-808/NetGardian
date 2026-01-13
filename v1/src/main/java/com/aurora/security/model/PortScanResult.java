package com.aurora.security.model;

import java.time.Duration;
import java.util.Collections;
import java.util.Map;

public record PortScanResult(String ip, Map<Integer, PortState> portStates, Duration duration) {

    public PortScanResult(String ip, Map<Integer, PortState> portStates, Duration duration) {
        Map<Integer, PortState> ps = (portStates == null) ? Collections.emptyMap() : portStates;
        this.ip = ip;
        this.portStates = Collections.unmodifiableMap(ps);
        this.duration = duration;
    }

    // Backwards-compatible getters used by UI code
    public String getIp() { return ip; }
    public Map<Integer, PortState> getPortStates() { return portStates; }
    public Duration getDuration() { return duration; }
}
