package com.projetids;

import java.awt.BasicStroke;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.io.FileWriter;
import java.io.IOException;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.HashSet;
import java.util.List;

import javax.swing.JButton;
import javax.swing.JFrame;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTable;
import javax.swing.SwingUtilities;
import javax.swing.table.DefaultTableModel;
import javax.swing.table.TableRowSorter;

import org.jfree.chart.ChartFactory;
import org.jfree.chart.ChartPanel;
import org.jfree.chart.JFreeChart;
import org.jfree.chart.axis.DateAxis;
import org.jfree.chart.axis.DateTickUnit;
import org.jfree.chart.axis.DateTickUnitType;
import org.jfree.chart.plot.XYPlot;
import org.jfree.chart.renderer.xy.XYLineAndShapeRenderer;
import org.jfree.data.time.Second;
import org.jfree.data.time.TimeSeries;
import org.jfree.data.time.TimeSeriesCollection;
import org.pcap4j.core.NotOpenException;
import org.pcap4j.core.PcapHandle;
import org.pcap4j.core.PcapNativeException;
import org.pcap4j.core.PcapNetworkInterface;
import org.pcap4j.core.Pcaps;
import org.pcap4j.packet.IpV4Packet;
import org.pcap4j.packet.Packet;
import org.pcap4j.packet.TcpPacket;
import org.pcap4j.packet.UdpPacket;
import org.pcap4j.packet.namednumber.IpNumber;

import weka.core.Instances;


public class PacketCaptureSwingImproved {

    private JFrame frame;
    private JTable table;
    private DefaultTableModel tableModel;
    private HashSet<String> packetSet;
    private PcapHandle handle;
    private Thread captureThread;
    private boolean capturing = false;

    // Séries pour le graphe
    private TimeSeries packetSeries;

    // Variable pour stocker l'interface réseau sélectionnée
    private PcapNetworkInterface selectedNif;

    public PacketCaptureSwingImproved() {
        frame = new JFrame("Visualisation des Paquets Capturés");
        frame.setDefaultCloseOperation(JFrame.EXIT_ON_CLOSE);
        frame.setSize(1200, 700);
        frame.setLayout(new BorderLayout());

        // Table des paquets capturés
        tableModel = new DefaultTableModel(new String[]{
            "Horodatage", "Protocole", "IP Source", "IP Destination", "Port Source", "Port Destination", "Taille", "Anomalie"
        }, 0);
        table = new JTable(tableModel);
        table.setFillsViewportHeight(true);

        TableRowSorter<DefaultTableModel> sorter = new TableRowSorter<>(tableModel);
        table.setRowSorter(sorter);
        packetSet = new HashSet<>();

        JScrollPane scrollPane = new JScrollPane(table);
        scrollPane.setPreferredSize(new Dimension(500, frame.getHeight()));

        // Initialisation du graphe
        packetSeries = new TimeSeries("Nombre de paquets");
        ChartPanel chartPanel = createTimeSeriesChart();
        chartPanel.setPreferredSize(new Dimension(700, frame.getHeight()));

        // Boutons pour exporter les logs et contrôler la capture
        JButton exportButton = new JButton("Enregistrer les Logs (CSV)");
        exportButton.addActionListener(e -> saveLogsToCSV());

        // Boutons pour exporter les logs et contrôler la capture
        JButton exportButtonarff = new JButton("Enregistrer les Logs (ARFF)");
        exportButtonarff.addActionListener(e -> saveLogsToARFF());

        JButton analyzeButton = new JButton("Analyser les Anomalies");
        
        analyzeButton.addActionListener(e -> analyzeAnomaliesWithWeka());


        JButton startButton = new JButton("Démarrer la capture");
        JButton stopButton = new JButton("Arrêter la capture");
        stopButton.setEnabled(false);

        startButton.addActionListener(e -> {
            try {
                if (selectedNif != null) {
                    startCapture(selectedNif);
                    startButton.setEnabled(false);
                    stopButton.setEnabled(true);
                } else {
                    JOptionPane.showMessageDialog(frame, "Aucune interface réseau sélectionnée !");
                }
            } catch (Exception ex) {
                JOptionPane.showMessageDialog(frame, "Erreur de démarrage : " + ex.getMessage());
            }
        });

        stopButton.addActionListener(e -> {
            try {
                stopCapture();
                startButton.setEnabled(true);
                stopButton.setEnabled(false);
            } catch (Exception ex) {
                JOptionPane.showMessageDialog(frame, "Erreur d'arrêt : " + ex.getMessage());
            }
        });

        // Ajout des boutons au panneau inférieur
        JPanel bottomPanel = new JPanel(new FlowLayout(FlowLayout.RIGHT));
        bottomPanel.add(startButton);
        bottomPanel.add(stopButton);
        bottomPanel.add(exportButton);
        bottomPanel.add(exportButtonarff);
        bottomPanel.add(analyzeButton);

        // Layout principal
        JSplitPane splitPane = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, scrollPane, chartPanel);
        splitPane.setDividerLocation(500);

        frame.add(splitPane, BorderLayout.CENTER);
        frame.add(bottomPanel, BorderLayout.SOUTH);
        frame.setVisible(true);

        // Listener pour arrêter la capture
        frame.addWindowListener(new java.awt.event.WindowAdapter() {
            @Override
            public void windowClosing(java.awt.event.WindowEvent windowEvent) {
                try {
                    stopCapture();
                } catch (NotOpenException e) {
                    e.printStackTrace();
                }
            }
        });

        // Sélection de l'interface réseau
        initializeNetworkInterface();
    }

    // Méthode pour sélectionner l'interface réseau
    private void initializeNetworkInterface() {
        try {
            List<PcapNetworkInterface> allDevs = Pcaps.findAllDevs();
            if (allDevs.isEmpty()) {
                JOptionPane.showMessageDialog(null, "Aucune interface réseau détectée !");
                return;
            }

            String[] interfaceNames = allDevs.stream()
                    .map(dev -> dev.getName() + " : " + dev.getDescription())
                    .toArray(String[]::new);

            String selectedInterface = (String) JOptionPane.showInputDialog(
                    null, "Sélectionnez une interface réseau :", "Interface Réseau",
                    JOptionPane.QUESTION_MESSAGE, null, interfaceNames, interfaceNames[0]);

            if (selectedInterface != null) {
                selectedNif = allDevs.get(java.util.Arrays.asList(interfaceNames).indexOf(selectedInterface));
            }

        } catch (PcapNativeException e) {
            e.printStackTrace();
            JOptionPane.showMessageDialog(null, "Erreur : " + e.getMessage());
        }
    }

    public void startCapture(PcapNetworkInterface nif) {
        try {
            handle = nif.openLive(65536, PcapNetworkInterface.PromiscuousMode.PROMISCUOUS, 50);
            System.out.println("Démarrage de la capture sur : " + nif.getDescription());
            capturing = true;

            captureThread = new Thread(() -> {
                try {
                    handle.loop(-1, this::processPacket);
                } catch (InterruptedException e) {
                    System.out.println("Capture arrêtée.");
                } catch (Exception e) {
                    e.printStackTrace();
                    JOptionPane.showMessageDialog(frame, "Erreur lors de la capture : " + e.getMessage());
                }
            });
            captureThread.start();

        } catch (Exception e) {
            e.printStackTrace();
            JOptionPane.showMessageDialog(frame, "Impossible de démarrer la capture : " + e.getMessage());
        }
    }

    private void processPacket(Packet packet) {
        try {
            final String[] protocol = {"Inconnu"};
            final String[] srcIp = {"N/A"};
            final String[] destIp = {"N/A"};
            final String[] srcPort = {"N/A"};
            final String[] destPort = {"N/A"};
            final int[] size = {packet.length()};

            if (packet.contains(IpV4Packet.class)) {
                IpV4Packet ipPacket = packet.get(IpV4Packet.class);
                srcIp[0] = ipPacket.getHeader().getSrcAddr().toString();
                destIp[0] = ipPacket.getHeader().getDstAddr().toString();

                IpNumber ipNumber = ipPacket.getHeader().getProtocol();
                if (ipNumber == IpNumber.TCP && packet.contains(TcpPacket.class)) {
                    protocol[0] = "TCP";
                    TcpPacket tcpPacket = packet.get(TcpPacket.class);
                    srcPort[0] = String.valueOf(tcpPacket.getHeader().getSrcPort().valueAsInt());
                    destPort[0] = String.valueOf(tcpPacket.getHeader().getDstPort().valueAsInt());
                } else if (ipNumber == IpNumber.UDP && packet.contains(UdpPacket.class)) {
                    protocol[0] = "UDP";
                    UdpPacket udpPacket = packet.get(UdpPacket.class);
                    srcPort[0] = String.valueOf(udpPacket.getHeader().getSrcPort().valueAsInt());
                    destPort[0] = String.valueOf(udpPacket.getHeader().getDstPort().valueAsInt());
                } else if (ipNumber == IpNumber.ICMPV4) {
                    protocol[0] = "ICMP";
                }
            }

            String timestamp = new SimpleDateFormat("HH:mm:ss").format(new Date());
            SwingUtilities.invokeLater(() -> addPacket(timestamp, protocol[0], srcIp[0], destIp[0], srcPort[0], destPort[0], size[0]));

        } catch (Exception e) {
            e.printStackTrace();
        }
    }

    private void addPacket(String timestamp, String protocol, String srcIp, String destIp, String srcPort, String destPort, int size) {
        String packetSignature = protocol + srcIp + destIp + srcPort + destPort + size;

        if (!packetSet.contains(packetSignature)) {
            packetSet.add(packetSignature);
            tableModel.addRow(new Object[]{timestamp, protocol, srcIp, destIp, srcPort, destPort, size});

            // Mise à jour du graphe
            packetSeries.addOrUpdate(new Second(new Date()), packetSeries.getItemCount() + 1);
        }
    }

    private ChartPanel createTimeSeriesChart() {
        TimeSeriesCollection dataset = new TimeSeriesCollection();
        dataset.addSeries(packetSeries);

        JFreeChart chart = ChartFactory.createTimeSeriesChart(
                "Paquets capturés dans le temps",
                "Temps (s)",
                "Nombre de Paquets",
                dataset,
                false,
                true,
                false
        );

        XYPlot plot = chart.getXYPlot();
        DateAxis xAxis = new DateAxis("Temps (secondes)");
        xAxis.setDateFormatOverride(new SimpleDateFormat("HH:mm:ss"));
        xAxis.setTickUnit(new DateTickUnit(DateTickUnitType.SECOND, 2));
        plot.setDomainAxis(xAxis);

        XYLineAndShapeRenderer renderer = new XYLineAndShapeRenderer();
        renderer.setSeriesPaint(0, Color.RED);
        renderer.setSeriesStroke(0, new BasicStroke(2.0f));
        plot.setRenderer(renderer);

        return new ChartPanel(chart);
    }

    private void saveLogsToCSV() {
        try (FileWriter writer = new FileWriter("paquets_logs.csv")) {
            for (int i = 0; i < tableModel.getColumnCount(); i++) {
                writer.write(tableModel.getColumnName(i) + ",");
            }
            writer.write("\n");

            for (int i = 0; i < tableModel.getRowCount(); i++) {
                for (int j = 0; j < tableModel.getColumnCount(); j++) {
                    writer.write(tableModel.getValueAt(i, j) + ",");
                }
                writer.write("\n");
            }

            JOptionPane.showMessageDialog(frame, "Logs sauvegardés dans 'paquets_logs.csv'.");
        } catch (IOException e) {
            JOptionPane.showMessageDialog(frame, "Erreur lors de la sauvegarde : " + e.getMessage());
            e.printStackTrace();
        }
    }


    private void saveLogsToARFF() {
        try (FileWriter writer = new FileWriter("paquets_logs.arff")) {
            // Définir les attributs (colonnes) pour ARFF
            writer.write("@relation PaquetsCapture\n\n");

            // Définir les attributs
            writer.write("@attribute Horodatage string\n");
            writer.write("@attribute Protocole {TCP, UDP, ICMP, N/A}\n");
            writer.write("@attribute 'IP Source' string\n");
            writer.write("@attribute 'IP Destination' string\n");
            writer.write("@attribute 'Port Source' integer\n");
            writer.write("@attribute 'Port Destination' integer\n");
            writer.write("@attribute Taille integer\n\n");

            // Section des données
            writer.write("@data\n");

            // Écrire les lignes de données dans le format ARFF
            for (int i = 0; i < tableModel.getRowCount(); i++) {
                String timestamp = (String) tableModel.getValueAt(i, 0);
                String protocol = (String) tableModel.getValueAt(i, 1);
                String srcIp = (String) tableModel.getValueAt(i, 2);
                String destIp = (String) tableModel.getValueAt(i, 3);
                String srcPort = (String) tableModel.getValueAt(i, 4);
                String destPort = (String) tableModel.getValueAt(i, 5);
                int size = (int) tableModel.getValueAt(i, 6);

                // Écrire chaque ligne de données dans le format ARFF
                writer.write(String.format("'%s','%s','%s','%s',%s,%s,%d\n",
                        timestamp, protocol, srcIp, destIp, srcPort, destPort, size));
            }

            JOptionPane.showMessageDialog(frame, "Logs sauvegardés dans 'paquets_logs.arff'.");
        } catch (IOException e) {
            JOptionPane.showMessageDialog(frame, "Erreur lors de la sauvegarde en ARFF : " + e.getMessage());
            e.printStackTrace();
        }
    }
    
    
    public void stopCapture() throws NotOpenException {
        if (handle != null && handle.isOpen()) {
            handle.breakLoop();
            handle.close();
        }
        capturing = false;
    }

    private void analyzeAnomaliesWithWeka() {
        try {
            // Appel à WekaAnomalyDetection pour analyser les anomalies
            Instances analyzedData = WekaAnomalyDetection.analyzeAnomalies("paquets_logs.arff");

            // Mettre à jour l'interface avec les résultats
            SwingUtilities.invokeLater(() -> {
                for (int i = 0; i < analyzedData.numInstances(); i++) {
                    int anomaly = (int) analyzedData.instance(i).value(analyzedData.numAttributes() - 1);
                    tableModel.setValueAt(anomaly == 1 ? "Anormal" : "Normal", i, tableModel.getColumnCount() - 1);
                }
            });

            JOptionPane.showMessageDialog(frame, "Analyse d'anomalies terminée !");
        } catch (Exception e) {
            JOptionPane.showMessageDialog(frame, "Erreur lors de l'analyse des anomalies : " + e.getMessage());
            e.printStackTrace();
        }
    }
    
    public static void main(String[] args) {
        SwingUtilities.invokeLater(PacketCaptureSwingImproved::new);
    }

}