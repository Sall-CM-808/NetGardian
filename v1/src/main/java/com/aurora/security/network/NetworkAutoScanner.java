package com.aurora.security.network;

import com.aurora.security.model.ActiveHost;
import com.aurora.security.model.EnhancedHost;
import com.aurora.security.model.ScanConfig;
import com.aurora.security.utils.ExecUtils;
import com.aurora.security.utils.IPRangeCalculator;
import com.aurora.security.utils.IPUtils;

import java.net.InetAddress;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Iterator;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;
import java.util.function.IntConsumer;

/**
 * Scanner réseau automatique qui détecte l'interface active, calcule la plage réseau,
 * et effectue un scan ping concurrent pour trouver les hôtes actifs.
 */
public record NetworkAutoScanner(ScanConfig config) {

    public NetworkAutoScanner {
        Objects.requireNonNull(config);
    }

    /**
     * Récupère l'adresse IPv4 locale.
     *
     * @return Adresse IPv4 locale
     * @throws Exception si l'adresse ne peut pas être déterminée
     */
    public String getLocalIP() throws Exception {
        return IPUtils.getLocalIPv4();
    }

    /**
     * Récupère les informations complètes sur l'interface réseau active.
     *
     * @return Informations sur l'interface réseau active
     * @throws Exception si l'interface ne peut pas être déterminée
     */
    public IPUtils.NetworkInterfaceInfo getActiveInterface() throws Exception {
        return IPUtils.getActiveNetworkInterface();
    }

    /**
     * Calcule la base du réseau (A.B.C) à partir d'une adresse IPv4.
     * Méthode maintenue pour compatibilité avec le code existant.
     *
     * @param ipv4 Adresse IPv4
     * @return Base du réseau (A.B.C)
     */
    public String getBaseNetwork(String ipv4) {
        return IPUtils.getBaseNetwork(ipv4);
    }

    /**
     * Scanne le réseau pour trouver les hôtes actifs.
     * Utilise l'interface réseau active pour déterminer la plage à scanner.
     *
     * @param cancel Signal d'annulation
     * @param onActive Callback appelé pour chaque hôte actif trouvé
     * @param onProgress Callback appelé pour indiquer la progression
     * @return Liste des hôtes actifs trouvés
     * @throws Exception si une erreur se produit pendant le scan
     */
    public List<EnhancedHost> scanNetwork(AtomicBoolean cancel,
                                        Consumer<EnhancedHost> onActive,
                                        IntConsumer onProgress) throws Exception {
        // Déterminer l'interface réseau active et la plage à scanner
        IPUtils.NetworkInterfaceInfo netInfo = getActiveInterface();
        String networkAddress = netInfo.getNetworkAddress();
        String broadcastAddress = netInfo.getBroadcastAddress();
        
        // Générer la plage d'adresses IP à scanner (exclure réseau et broadcast)
        Iterator<String> ipRange = IPRangeCalculator.networkRangeIterator(netInfo.getIpv4Address(), netInfo.getPrefixLength());
        List<EnhancedHost> found = Collections.synchronizedList(new ArrayList<>());

        try (ExecutorService pool = Executors.newFixedThreadPool(config.getMaxThreadsPing())) {
            // Compter le nombre d'adresses à scanner pour la progression
            int total = (int) Math.pow(2, 32 - netInfo.getPrefixLength()) - 2;
            total = Math.max(1, Math.min(total, 65534)); // Limiter pour éviter les très grands réseaux
            
            // Soumettre les tâches de ping pour chaque adresse IP
            while (ipRange.hasNext()) {
                if (cancel.get()) break;
                final String ip = ipRange.next();
                
                pool.submit(() -> {
                    if (cancel.get()) return;
                    EnhancedHost host = pingHost(ip, config.getPingTimeoutMs());
                    if (host != null) {
                        found.add(host);
                        if (onActive != null) onActive.accept(host);
                    }
                    if (onProgress != null) onProgress.accept(1);
                });
            }

            pool.shutdown();
            try {
                // Attendre avec un timeout proportionnel à la taille du réseau
                boolean ok = pool.awaitTermination(
                        Math.max(5, total * (long) config.getPingTimeoutMs() / config.getMaxThreadsPing()) + 2000,
                        TimeUnit.MILLISECONDS);
                if (!ok) pool.shutdownNow();
            } catch (InterruptedException e) {
                pool.shutdownNow();
                Thread.currentThread().interrupt();
            }
        }
        
        return new ArrayList<>(found);
    }

    /**
     * Effectue un ping sur une adresse IP et récupère les informations d'hôte.
     *
     * @param ip Adresse IP à pinger
     * @param timeoutMs Timeout en millisecondes
     * @return Hôte actif ou null si non joignable
     */
    private EnhancedHost pingHost(String ip, int timeoutMs) {
        long start = System.nanoTime();
        try {
            InetAddress addr = InetAddress.getByName(ip);

            // 1) Essayer la méthode Java (peut marcher selon l'environnement/permissions)
            boolean reachable = false;
            try {
                reachable = addr.isReachable(timeoutMs);
            } catch (Exception ignore) {}

            Integer ttl = null;

            // 2) Faire un ping OS pour récupérer le TTL si possible (même si déjà reachable)
            ExecUtils.PingResult pingResult = ExecUtils.ping(ip, timeoutMs);
            if (pingResult.isReachable()) {
                reachable = true;
                ttl = pingResult.getTtl();
            }

            if (reachable) {
                String hostname;
                try {
                    String canonical = addr.getCanonicalHostName();
                    hostname = canonical != null && !canonical.equals(ip) ? canonical : null;
                } catch (Exception e) {
                    hostname = null;
                }

                long rttMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start);
                ActiveHost baseHost = new ActiveHost(ip, hostname, rttMs, Instant.now());
                return new EnhancedHost(baseHost, ttl);
            }
        } catch (Exception ignored) {
            // Ignorer les erreurs de ping
        }
        return null;
    }
}
