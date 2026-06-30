package com.projetids;

import org.pcap4j.core.PcapNetworkInterface;
import org.pcap4j.core.Pcaps;
import java.util.List;

public class ListNetworkInterfaces {
    public static void main(String[] args) {
        try {
            List<PcapNetworkInterface> devices = Pcaps.findAllDevs();
            if (devices == null || devices.isEmpty()) {
                System.out.println("Aucune interface réseau trouvée !");
                return;
            }

            System.out.println("Interfaces réseau disponibles :");
            for (PcapNetworkInterface device : devices) {
                System.out.println(device.getName() + " - " + device.getDescription());
            }
        } catch (Exception e) {
            e.printStackTrace();
        }
    }
}
