# 🛡️ IDS — Système de détection d'intrusions basé sur le Machine Learning

Système de détection d'intrusions réseau (IDS) développé en Java, combinant capture de paquets en temps réel et détection d'anomalies par Machine Learning (Isolation Forest, via la bibliothèque Weka).

## ✨ Fonctionnalités

- **Capture de paquets en temps réel** via pcap4j, avec interface graphique Swing
- **Détection d'anomalies** par algorithme Isolation Forest (non supervisé) entraîné avec Weka
- **Analyse du trafic** : protocole, IP source/destination, ports, taille des paquets
- **Visualisation graphique** des résultats avec JFreeChart
- **Export des logs** de capture au format CSV/ARFF pour analyse ultérieure

## 🛠️ Stack technique

- **Langage** : Java
- **Capture réseau** : pcap4j
- **Machine Learning** : Weka (Isolation Forest)
- **Interface graphique** : Java Swing
- **Visualisation** : JFreeChart
- **Build** : Maven

## 📦 Prérequis

- Java JDK 8+
- Maven
- Npcap (Windows) ou libpcap (Linux/Mac) installé sur le système, requis par pcap4j pour la capture de paquets

## 🚀 Installation et lancement

```bash
git clone https://github.com/Othmane-elardi/ids-machine-learning.git
cd ids-machine-learning/projetids
mvn clean install
mvn exec:java -Dexec.mainClass="com.projetids.PacketCaptureSwingImproved"
```

## 📊 Données

Le fichier `paquets_logs.csv` / `paquets_logs.arff` contient un échantillon de capture de trafic réseau utilisé pour entraîner et tester le modèle de détection d'anomalies.

## 📸 Aperçu

*(Ajoute ici une capture d'écran de l'interface de capture et du graphique de détection)*

## 📄 Licence

Projet académique réalisé dans le cadre de ma formation d'Ingénieur d'État en Réseaux et Télécommunications.
