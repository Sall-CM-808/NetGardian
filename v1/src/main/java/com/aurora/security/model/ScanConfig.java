package com.aurora.security.model;

import java.util.ArrayList;
import java.util.List;

public class ScanConfig {
    private final int pingTimeoutMs;
    private final int portTimeoutMs;
    private final int maxThreadsPing;
    private final int maxThreadsPorts;
    private final List<Integer> ports;

    private ScanConfig(Builder b) {
        this.pingTimeoutMs = b.pingTimeoutMs;
        this.portTimeoutMs = b.portTimeoutMs;
        this.maxThreadsPing = b.maxThreadsPing;
        this.maxThreadsPorts = b.maxThreadsPorts;
        this.ports = List.copyOf(b.ports);
    }

    public int getPingTimeoutMs() { return pingTimeoutMs; }
    public int getPortTimeoutMs() { return portTimeoutMs; }
    public int getMaxThreadsPing() { return maxThreadsPing; }
    public int getMaxThreadsPorts() { return maxThreadsPorts; }
    public List<Integer> getPorts() { return ports; }

    public static Builder builder() { return new Builder(); }

    public static class Builder {
        private int pingTimeoutMs = 200;
        private int portTimeoutMs = 150;
        private int maxThreadsPing = 100;
        private int maxThreadsPorts = 200;
        private final List<Integer> ports = defaultPorts();

        public Builder pingTimeoutMs(int v) { this.pingTimeoutMs = v; return this; }
        public Builder portTimeoutMs(int v) { this.portTimeoutMs = v; return this; }
        public Builder maxThreadsPing(int v) { this.maxThreadsPing = v; return this; }
        public Builder maxThreadsPorts(int v) { this.maxThreadsPorts = v; return this; }
        

        public ScanConfig build() { return new ScanConfig(this); }

        private static List<Integer> defaultPorts() {
            List<Integer> p = new ArrayList<>();
            for (int i = 1; i <= 1024; i++) p.add(i);
            return p;
        }
    }
}
