package com.aurora.security.utils;

import java.net.*;
import java.util.*;

/**
 * Utilitaires pour la manipulation des adresses IP et la détection des interfaces réseau.
 */
public final class IPUtils {
    private IPUtils() {}

    /**
     * Représente une interface réseau avec son adresse IPv4 et son préfixe.
     */
    public static class NetworkInterfaceInfo {
        private final NetworkInterface networkInterface;
        private final String ipv4Address;
        private final short prefixLength;

        public NetworkInterfaceInfo(NetworkInterface networkInterface, String ipv4Address, short prefixLength) {
            this.networkInterface = networkInterface;
            this.ipv4Address = ipv4Address;
            this.prefixLength = prefixLength;
        }

        public NetworkInterface getNetworkInterface() {
            return networkInterface;
        }

        public String getIpv4Address() {
            return ipv4Address;
        }

        public short getPrefixLength() {
            return prefixLength;
        }

        public String getNetworkAddress() {
            return IPRangeCalculator.calculateNetworkAddress(ipv4Address, prefixLength);
        }

        public String getBroadcastAddress() {
            return IPRangeCalculator.calculateBroadcastAddress(ipv4Address, prefixLength);
        }

        @Override
        public String toString() {
            return networkInterface.getName() + " - " + ipv4Address + "/" + prefixLength;
        }
    }

    /**
     * Détecte l'interface réseau active avec son adresse IPv4 et son préfixe.
     * Priorise les interfaces non-loopback, non-virtuelles, actives.
     *
     * @return Information sur l'interface réseau active
     * @throws SocketException si une erreur réseau se produit
     * @throws UnknownHostException si aucune interface IPv4 n'est trouvée
     */
    public static NetworkInterfaceInfo getActiveNetworkInterface() throws SocketException, UnknownHostException {
        List<NetworkInterfaceInfo> interfaces = getAllNetworkInterfaces();
        
        // Priorité 1: Interface non-loopback, non-virtuelle, active avec IPv4
        for (NetworkInterfaceInfo info : interfaces) {
            NetworkInterface netIf = info.getNetworkInterface();
            if (netIf.isUp() && !netIf.isLoopback() && !netIf.isVirtual() && !netIf.isPointToPoint()) {
                String ip = info.getIpv4Address();
                if (ip != null && !ip.startsWith("169.254.")) { // Éviter APIPA
                    return info;
                }
            }
        }
        
        // Priorité 2: N'importe quelle interface active avec IPv4 (sauf loopback)
        for (NetworkInterfaceInfo info : interfaces) {
            NetworkInterface netIf = info.getNetworkInterface();
            if (netIf.isUp() && !netIf.isLoopback()) {
                String ip = info.getIpv4Address();
                if (ip != null && !ip.startsWith("169.254.")) {
                    return info;
                }
            }
        }
        
        // Priorité 3: Même loopback si rien d'autre n'est disponible
        for (NetworkInterfaceInfo info : interfaces) {
            if (info.getNetworkInterface().isUp()) {
                return info;
            }
        }
        
        // Fallback: InetAddress.getLocalHost()
        InetAddress localHost = InetAddress.getLocalHost();
        if (localHost instanceof Inet4Address) {
            NetworkInterface netIf = NetworkInterface.getByInetAddress(localHost);
            if (netIf != null) {
                for (InterfaceAddress ifAddr : netIf.getInterfaceAddresses()) {
                    InetAddress addr = ifAddr.getAddress();
                    if (addr instanceof Inet4Address) {
                        return new NetworkInterfaceInfo(netIf, addr.getHostAddress(), ifAddr.getNetworkPrefixLength());
                    }
                }
            }
            // Si on ne peut pas obtenir le préfixe, on suppose /24
            return new NetworkInterfaceInfo(null, localHost.getHostAddress(), (short)24);
        }
        
        throw new UnknownHostException("Aucune interface IPv4 trouvée");
    }

    /**
     * Récupère toutes les interfaces réseau avec leurs adresses IPv4 et préfixes.
     *
     * @return Liste des interfaces réseau avec leurs informations
     * @throws SocketException si une erreur réseau se produit
     */
    public static List<NetworkInterfaceInfo> getAllNetworkInterfaces() throws SocketException {
        List<NetworkInterfaceInfo> result = new ArrayList<>();
        Enumeration<NetworkInterface> nets = NetworkInterface.getNetworkInterfaces();
        
        while (nets.hasMoreElements()) {
            NetworkInterface netIf = nets.nextElement();
            for (InterfaceAddress ifAddr : netIf.getInterfaceAddresses()) {
                InetAddress addr = ifAddr.getAddress();
                if (addr instanceof Inet4Address) {
                    result.add(new NetworkInterfaceInfo(
                        netIf,
                        addr.getHostAddress(),
                        ifAddr.getNetworkPrefixLength()
                    ));
                }
            }
        }
        
        return result;
    }

    /**
     * Récupère l'adresse IPv4 locale.
     * Méthode maintenue pour compatibilité avec le code existant.
     *
     * @return Adresse IPv4 locale
     * @throws SocketException si une erreur réseau se produit
     * @throws UnknownHostException si aucune adresse IPv4 n'est trouvée
     */
    public static String getLocalIPv4() throws SocketException, UnknownHostException {
        return getActiveNetworkInterface().getIpv4Address();
    }

    /**
     * Extrait la base du réseau (A.B.C) d'une adresse IPv4.
     * Méthode maintenue pour compatibilité avec le code existant.
     *
     * @param ipv4 Adresse IPv4
     * @return Base du réseau (A.B.C)
     */
    public static String getBaseNetwork(String ipv4) {
        String[] parts = ipv4.split("\\.");
        if (parts.length != 4) throw new IllegalArgumentException("Invalid IPv4: " + ipv4);
        return parts[0] + "." + parts[1] + "." + parts[2];
    }

    /**
     * Vérifie si une chaîne est une adresse IPv4 valide.
     *
     * @param ip Chaîne à vérifier
     * @return true si la chaîne est une adresse IPv4 valide
     */
    public static boolean isValidIPv4(String ip) {
        if (ip == null) return false;
        String[] parts = ip.split("\\.");
        if (parts.length != 4) return false;
        try {
            for (String p : parts) {
                int n = Integer.parseInt(p);
                if (n < 0 || n > 255) return false;
            }
            return true;
        } catch (NumberFormatException e) {
            return false;
        }
    }
}
