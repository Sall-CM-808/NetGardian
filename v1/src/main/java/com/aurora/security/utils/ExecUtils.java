package com.aurora.security.utils;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Utilitaires pour l'exécution de commandes système.
 */
public final class ExecUtils {
    private ExecUtils() {}

    /**
     * Résultat d'un ping avec TTL extrait.
     */
    public static class PingResult {
        private final boolean reachable;
        private final Integer ttl;

        public PingResult(boolean reachable, Integer ttl) {
            this.reachable = reachable;
            this.ttl = ttl;
        }

        public boolean isReachable() {
            return reachable;
        }

        public Integer getTtl() {
            return ttl;
        }
    }

    /**
     * Exécute un ping vers l'adresse IP spécifiée et extrait le TTL si disponible.
     *
     * @param ip Adresse IP à pinger
     * @param timeoutMs Timeout en millisecondes
     * @return Résultat du ping avec TTL si disponible
     */
    public static PingResult ping(String ip, int timeoutMs) {
        String os = System.getProperty("os.name").toLowerCase();
        ProcessBuilder pb;
        Pattern ttlPattern;

        try {
            if (os.contains("win")) {
                // -n 1: one echo, -w timeout in ms
                pb = new ProcessBuilder("cmd.exe", "/c", "ping -n 1 -w " + timeoutMs + " " + ip);
                ttlPattern = Pattern.compile("TTL=(\\d+)", Pattern.CASE_INSENSITIVE);
            } else if (os.contains("mac") || os.contains("nix") || os.contains("nux") || os.contains("aix")) {
                // Correction: timeoutMs / 1000.0 pour convertir en secondes
                int timeoutSec = Math.max(1, (int) Math.ceil(timeoutMs / 1000.0));
                // -c 1: one packet, -W timeoutSec (Linux), macOS uses -W in ms but not consistent; fallback to -t/-W seconds
                pb = new ProcessBuilder("/bin/sh", "-c", "ping -c 1 -W " + timeoutSec + " " + ip);
                ttlPattern = Pattern.compile("ttl=(\\d+)", Pattern.CASE_INSENSITIVE);
            } else {
                return new PingResult(false, null);
            }

            Process p = pb.redirectErrorStream(true).start();
            boolean finished = p.waitFor(Math.max(1, timeoutMs) + 500, TimeUnit.MILLISECONDS);
            
            if (!finished) {
                p.destroyForcibly();
                return new PingResult(false, null);
            }

            boolean reachable = p.exitValue() == 0;
            Integer ttl = null;

            // Extraire le TTL si le ping a réussi
            if (reachable) {
                try (BufferedReader reader = new BufferedReader(new InputStreamReader(p.getInputStream()))) {
                    String line;
                    while ((line = reader.readLine()) != null) {
                        Matcher matcher = ttlPattern.matcher(line);
                        if (matcher.find()) {
                            ttl = Integer.parseInt(matcher.group(1));
                            break;
                        }
                    }
                }
            }

            return new PingResult(reachable, ttl);
        } catch (IOException | InterruptedException e) {
            Thread.currentThread().interrupt();
            return new PingResult(false, null);
        }
    }

    /**
     * Méthode de compatibilité avec le code existant.
     * 
     * @param ip Adresse IP à pinger
     * @param timeoutMs Timeout en millisecondes
     * @return true si l'hôte est joignable
     */
    public static boolean pingReachable(String ip, int timeoutMs) {
        return ping(ip, timeoutMs).isReachable();
    }
}
