package com.aurora.security.network;

import com.aurora.security.model.PortScanResult;
import com.aurora.security.model.PortState;
import com.aurora.security.model.ScanConfig;

import java.net.InetSocketAddress;
import java.net.Socket;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.*;

public record PortScanner(ScanConfig config) {

    public PortScanner {
        Objects.requireNonNull(config);
    }

    public PortScanResult scanPorts(String ip) throws InterruptedException {
        Instant start = Instant.now();
        ConcurrentHashMap<Integer, PortState> states = new ConcurrentHashMap<>();
        List<Integer> ports = new ArrayList<>(config.getPorts());

        try (ExecutorService pool = Executors.newFixedThreadPool(config.getMaxThreadsPorts())) {
            for (Integer port : ports) {
                pool.submit(() -> states.put(port, probe(ip, port, config.getPortTimeoutMs())));
            }
            pool.shutdown();
            long timeoutMs = Math.max(10,
                    ports.size() * (long) config.getPortTimeoutMs() / Math.max(1, config.getMaxThreadsPorts())) + 5000L;
            try {
                boolean ok = pool.awaitTermination(timeoutMs, TimeUnit.MILLISECONDS);
                if (!ok) {
                    pool.shutdownNow();
                }
            } catch (InterruptedException e) {
                pool.shutdownNow();
                Thread.currentThread().interrupt();
                throw e;
            }
        }

        Map<Integer, PortState> result = Collections.unmodifiableMap(states);
        return new PortScanResult(ip, result, Duration.between(start, Instant.now()));
    }

    private PortState probe(String ip, int port, int timeoutMs) {
        try (Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress(ip, port), timeoutMs);
            return PortState.OPEN;
        } catch (java.net.SocketTimeoutException e) {
            return PortState.FILTERED;
        } catch (Exception e) {
            // Connection refused or unreachable
            return PortState.CLOSED;
        }
    }
}
