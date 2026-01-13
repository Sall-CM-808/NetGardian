package com.aurora.security.utils;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;
import java.util.NoSuchElementException;

/**
 * Utilitaire pour calculer les plages réseau IPv4 à partir d'une adresse et d'un préfixe.
 * Permet de convertir entre formats d'adresse IP, calculer les adresses réseau/broadcast,
 * et générer des plages d'adresses IP pour le scan.
 */
public class IPRangeCalculator {
    
    /**
     * Convertit une adresse IPv4 en entier 32 bits.
     * 
     * @param ipAddress Adresse IPv4 au format "A.B.C.D"
     * @return Représentation entière de l'adresse IP
     * @throws IllegalArgumentException si l'adresse IP est invalide
     */
    public static int ipToInt(String ipAddress) {
        if (ipAddress == null || !IPUtils.isValidIPv4(ipAddress)) {
            throw new IllegalArgumentException("Adresse IPv4 invalide: " + ipAddress);
        }
        
        String[] octets = ipAddress.split("\\.");
        return (Integer.parseInt(octets[0]) << 24) |
               (Integer.parseInt(octets[1]) << 16) |
               (Integer.parseInt(octets[2]) << 8) |
               Integer.parseInt(octets[3]);
    }
    
    /**
     * Convertit un entier 32 bits en adresse IPv4.
     * 
     * @param ip Représentation entière de l'adresse IP
     * @return Adresse IPv4 au format "A.B.C.D"
     */
    public static String intToIp(int ip) {
        return ((ip >> 24) & 0xFF) + "." +
               ((ip >> 16) & 0xFF) + "." +
               ((ip >> 8) & 0xFF) + "." +
               (ip & 0xFF);
    }
    
    /**
     * Calcule le masque réseau à partir d'un préfixe CIDR.
     * 
     * @param prefixLength Longueur du préfixe (0-32)
     * @return Masque réseau en entier 32 bits
     * @throws IllegalArgumentException si le préfixe est invalide
     */
    public static int calculateMask(int prefixLength) {
        if (prefixLength < 0 || prefixLength > 32) {
            throw new IllegalArgumentException("Préfixe CIDR invalide: " + prefixLength);
        }
        return prefixLength == 0 ? 0 : ~((1 << (32 - prefixLength)) - 1);
    }
    
    /**
     * Calcule l'adresse réseau à partir d'une adresse IP et d'un préfixe.
     * 
     * @param ip Adresse IP au format "A.B.C.D"
     * @param prefixLength Longueur du préfixe (0-32)
     * @return Adresse réseau au format "A.B.C.D"
     */
    public static String calculateNetworkAddress(String ip, int prefixLength) {
        int ipInt = ipToInt(ip);
        int mask = calculateMask(prefixLength);
        return intToIp(ipInt & mask);
    }
    
    /**
     * Calcule l'adresse de broadcast à partir d'une adresse IP et d'un préfixe.
     * 
     * @param ip Adresse IP au format "A.B.C.D"
     * @param prefixLength Longueur du préfixe (0-32)
     * @return Adresse de broadcast au format "A.B.C.D"
     */
    public static String calculateBroadcastAddress(String ip, int prefixLength) {
        int ipInt = ipToInt(ip);
        int mask = calculateMask(prefixLength);
        return intToIp(ipInt | ~mask);
    }
    
    /**
     * Génère une liste d'adresses IP dans une plage donnée.
     * 
     * @param startIp Adresse IP de début au format "A.B.C.D"
     * @param endIp Adresse IP de fin au format "A.B.C.D"
     * @return Liste d'adresses IP dans la plage
     */
    public static List<String> generateIpRange(String startIp, String endIp) {
        int start = ipToInt(startIp);
        int end = ipToInt(endIp);
        
        if (start > end) {
            throw new IllegalArgumentException("L'adresse de début doit être inférieure à l'adresse de fin");
        }
        
        List<String> ipRange = new ArrayList<>(end - start + 1);
        for (int i = start; i <= end; i++) {
            ipRange.add(intToIp(i));
        }
        return ipRange;
    }
    
    /**
     * Génère une liste d'adresses IP dans un réseau (exclut l'adresse réseau et broadcast).
     * 
     * @param ip Adresse IP dans le réseau
     * @param prefixLength Longueur du préfixe
     * @return Liste d'adresses IP dans le réseau (hors réseau et broadcast)
     */
    public static List<String> generateNetworkRange(String ip, int prefixLength) {
        String networkAddress = calculateNetworkAddress(ip, prefixLength);
        String broadcastAddress = calculateBroadcastAddress(ip, prefixLength);
        
        int networkInt = ipToInt(networkAddress);
        int broadcastInt = ipToInt(broadcastAddress);
        
        // Si c'est un /31 ou /32, pas d'adresses hôtes utilisables
        if (broadcastInt - networkInt <= 1) {
            return List.of();
        }
        
        // Exclure l'adresse réseau et broadcast
        List<String> ipRange = new ArrayList<>(broadcastInt - networkInt - 1);
        for (int i = networkInt + 1; i < broadcastInt; i++) {
            ipRange.add(intToIp(i));
        }
        return ipRange;
    }
    
    /**
     * Crée un itérateur pour parcourir une plage d'adresses IP.
     * Utile pour les grands réseaux où générer toute la liste serait inefficace.
     * 
     * @param startIp Adresse IP de début
     * @param endIp Adresse IP de fin
     * @return Itérateur sur la plage d'adresses IP
     */
    public static Iterator<String> ipRangeIterator(String startIp, String endIp) {
        final int start = ipToInt(startIp);
        final int end = ipToInt(endIp);
        
        return new Iterator<>() {
            private int current = start;
            
            @Override
            public boolean hasNext() {
                return current <= end;
            }
            
            @Override
            public String next() {
                if (!hasNext()) {
                    throw new NoSuchElementException();
                }
                return intToIp(current++);
            }
        };
    }
    
    /**
     * Crée un itérateur pour parcourir les adresses IP d'un réseau (hors réseau et broadcast).
     * 
     * @param ip Adresse IP dans le réseau
     * @param prefixLength Longueur du préfixe
     * @return Itérateur sur les adresses IP du réseau
     */
    public static Iterator<String> networkRangeIterator(String ip, int prefixLength) {
        String networkAddress = calculateNetworkAddress(ip, prefixLength);
        String broadcastAddress = calculateBroadcastAddress(ip, prefixLength);
        
        final int start = ipToInt(networkAddress) + 1;
        final int end = ipToInt(broadcastAddress) - 1;
        
        return new Iterator<>() {
            private int current = start;
            
            @Override
            public boolean hasNext() {
                return current <= end;
            }
            
            @Override
            public String next() {
                if (!hasNext()) {
                    throw new NoSuchElementException();
                }
                return intToIp(current++);
            }
        };
    }
    
    /**
     * Vérifie si une adresse IP appartient à un réseau.
     * 
     * @param ip Adresse IP à vérifier
     * @param networkIp Adresse IP du réseau
     * @param prefixLength Longueur du préfixe
     * @return true si l'adresse IP appartient au réseau
     */
    public static boolean isInNetwork(String ip, String networkIp, int prefixLength) {
        int ipInt = ipToInt(ip);
        int networkInt = ipToInt(calculateNetworkAddress(networkIp, prefixLength));
        int mask = calculateMask(prefixLength);
        
        return (ipInt & mask) == networkInt;
    }
    
    /**
     * Convertit une adresse InetAddress en chaîne IPv4.
     * 
     * @param address Adresse InetAddress
     * @return Adresse IPv4 au format "A.B.C.D"
     */
    public static String inetAddressToString(InetAddress address) {
        if (address == null) return null;
        return address.getHostAddress();
    }
    
    /**
     * Convertit une chaîne IPv4 en InetAddress.
     * 
     * @param ip Adresse IPv4 au format "A.B.C.D"
     * @return Objet InetAddress
     * @throws UnknownHostException si l'adresse est invalide
     */
    public static InetAddress stringToInetAddress(String ip) throws UnknownHostException {
        if (ip == null || !IPUtils.isValidIPv4(ip)) {
            throw new IllegalArgumentException("Adresse IPv4 invalide: " + ip);
        }
        return InetAddress.getByName(ip);
    }
}
