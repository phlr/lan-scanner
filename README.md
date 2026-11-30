# LAN Scanner

Scanner de réseau local en Python : détecte les appareils connectés et affiche un tableau mis à jour automatiquement.

## Colonnes affichées

| Colonne | Description |
|---|---|
| IP | Adresse IP de l'appareil |
| Nom du terminal | Nom d'hôte (DNS inverse) |
| MAC | Adresse physique |
| Ports ouverts | Ports TCP détectés ouverts |
| Sortie | Trafic émis par l'appareil depuis le début du scan |
| Entrée | Trafic reçu par l'appareil depuis le début du scan |

Le tableau se rafraîchit toutes les minutes (modifiable).

## Installation

```bash
pip install -r requirements.txt
```

## Utilisation

```bash
sudo python3 lan_scanner.py
```

Les privilèges root sont nécessaires pour le scan ARP et la capture de paquets.

### Options

```bash
sudo python3 lan_scanner.py --interval 30          # mise à jour toutes les 30 s (défaut : 60)
sudo python3 lan_scanner.py --ports 22,80,443      # ports TCP à tester (défaut : liste de ports courants)
sudo python3 lan_scanner.py --interface eth0       # forcer l'interface réseau
```

## Remarques

- **Sortie** = trafic émis par l'appareil, **Entrée** = trafic reçu par l'appareil, cumulés depuis le lancement du scan.
- Sur un réseau commuté (switch/Wi-Fi), la capture ne voit que le trafic diffusé (broadcast/multicast) et le trafic impliquant la machine qui scanne. Les volumes par appareil sont donc indicatifs.
- Utilisez cet outil uniquement sur un réseau dont vous avez l'autorisation.
