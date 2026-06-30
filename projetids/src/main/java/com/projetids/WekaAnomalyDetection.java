package com.projetids;

import weka.clusterers.SimpleKMeans;
import weka.core.Instances;
import weka.core.converters.ConverterUtils.DataSource;
import weka.filters.Filter;
import weka.filters.unsupervised.attribute.Remove;
import weka.filters.unsupervised.attribute.StringToNominal;

public class WekaAnomalyDetection {

    public static Instances analyzeAnomalies(String arffFilePath) throws Exception {
        // Charger les données depuis le fichier ARFF
        DataSource source = new DataSource(arffFilePath);
        Instances data = source.getDataSet();

        // Convertir les attributs String en nominal (catégorique)
        for (int i = 0; i < data.numAttributes(); i++) {
            if (data.attribute(i).isString()) {
                StringToNominal filter = new StringToNominal();
                filter.setAttributeRange(String.valueOf(i + 1));
                filter.setInputFormat(data);
                data = Filter.useFilter(data, filter);
            }
        }

        // Optionnel : Supprimer les colonnes inutiles (par exemple, horodatage)
        Remove remove = new Remove();
        remove.setAttributeIndices("1"); // Par exemple, supprimer la première colonne (horodatage)
        remove.setInputFormat(data);
        data = Filter.useFilter(data, remove);

        // Détection d'anomalies avec SimpleKMeans
        SimpleKMeans kmeans = new SimpleKMeans();
        kmeans.setNumClusters(2); // 2 clusters : Normal et Anormal
        kmeans.buildClusterer(data);

        // Ajouter une colonne pour les résultats
        Instances newData = new Instances(data);
        newData.insertAttributeAt(newData.attribute(0).copy("Anomaly"), newData.numAttributes());
        for (int i = 0; i < data.numInstances(); i++) {
            int cluster = kmeans.clusterInstance(data.instance(i));
            newData.instance(i).setValue(newData.numAttributes() - 1, cluster == 1 ? 1 : 0);
        }

        return newData;
    }
}
