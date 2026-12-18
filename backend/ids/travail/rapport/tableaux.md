# Résultats expérimentaux — Kaggle vs KaliLinuxVLoc

### Tableau 1 — Performances de détection (jeu de test)

| Modèle | Accuracy (%) | Precision (%) | Recall (%) | F1-score | FPR (%) |
| --- | --- | --- | --- | --- | --- |
| Random Forest | 99,78 | 99,76 | 98,93 | **0,9934** | **0,05** |
| Decision Tree | 99,70 | 98,93 | 99,29 | 0,9911 | 0,22 |
| Gradient Boosting | 99,63 | 99,56 | 98,26 | 0,9890 | 0,09 |
| MLP (Keras) | 96,83 | 85,04 | 98,45 | 0,9126 | 3,50 |
| Linear SVM | 95,28 | 87,40 | 84,07 | 0,8570 | 2,45 |
| Logistic Regression | 94,87 | 85,62 | 83,52 | 0,8456 | 2,84 |
| Naive Bayes | 75,44 | 40,53 | 98,34 | 0,5740 | 29,19 |

FPR : plus faible = meilleur ; autres colonnes : plus élevé = meilleur.

### Tableau 2 — Latence d'inférence unitaire (1 flux par appel, 1 thread)

| Modèle | Kaggle moy. (ms) | Kaggle P95 (ms) | KaliLinuxVLoc moy. (ms) | KaliLinuxVLoc P95 (ms) | Ratio KaliLinuxVLoc/Kaggle |
| --- | --- | --- | --- | --- | --- |
| Decision Tree | 0,217 ± 0,050 | 0,300 ± 0,068 | 0,203 ± 0,001 | 0,234 ± 0,005 | 0,94 |
| Random Forest | 8,947 ± 0,493 | 11,985 ± 0,356 | 9,543 ± 0,093 | 10,384 ± 0,195 | 1,07 |
| Gradient Boosting | 0,416 ± 0,003 | 0,540 ± 0,024 | 0,439 ± 0,009 | 0,512 ± 0,044 | 1,05 |
| Logistic Regression | 0,166 ± 0,033 | 0,251 ± 0,032 | 0,171 ± 0,001 | 0,188 ± 0,003 | 1,03 |
| Linear SVM | 0,159 ± 0,035 | 0,237 ± 0,042 | 0,173 ± 0,001 | 0,191 ± 0,006 | 1,09 |
| Naive Bayes | 0,210 ± 0,025 | 0,291 ± 0,007 | 0,232 ± 0,002 | 0,256 ± 0,006 | 1,11 |
| MLP (Keras) | 5,186 ± 0,316 | 6,663 ± 0,351 | 4,382 ± 0,069 | 5,009 ± 0,346 | 0,84 |

Moyenne ± écart-type sur les répétitions. Plus faible = meilleur.

### Tableau 3 — Traitement par lots de 1 000 flux et débit (1 thread)

| Modèle | Kaggle (ms/flux) | KaliLinuxVLoc (ms/flux) | Kaggle (flux/s) | KaliLinuxVLoc (flux/s) |
| --- | --- | --- | --- | --- |
| Decision Tree | 0,00036 ± 0,00005 | 0,00031 ± 0,00001 | 2 822 759 ± 376 742 | 3 281 979 ± 144 515 |
| Random Forest | 0,01702 ± 0,00050 | 0,01625 ± 0,00008 | 58 780 ± 1 736 | 61 540 ± 321 |
| Gradient Boosting | 0,00260 ± 0,00015 | 0,00207 ± 0,00008 | 385 912 ± 22 515 | 483 178 ± 18 206 |
| Logistic Regression | 0,00041 ± 0,00004 | 0,00035 ± 0,00001 | 2 469 952 ± 244 041 | 2 870 247 ± 110 372 |
| Linear SVM | 0,00037 ± 0,00005 | 0,00035 ± 0,00002 | 2 703 712 ± 288 964 | 2 869 684 ± 125 090 |
| Naive Bayes | 0,00122 ± 0,00014 | 0,00129 ± 0,00008 | 826 109 ± 92 627 | 779 495 ± 43 827 |
| MLP (Keras) | 0,00811 ± 0,00148 | 0,00718 ± 0,00015 | 126 114 ± 18 999 | 139 317 ± 2 821 |

Débit = 1 000 / latence par lot.

### Tableau 4 — Consommation de ressources en inférence

| Modèle | CPU Kaggle (% cœur) | CPU KaliLinuxVLoc (% cœur) | RAM modèle Kaggle (Mo) | RAM modèle KaliLinuxVLoc (Mo) | RAM pic KaliLinuxVLoc (Mo) |
| --- | --- | --- | --- | --- | --- |
| Decision Tree | 100 ± 0 | 100 ± 0 | 0,1 ± 0,0 | 0,1 ± 0,0 | 0,3 ± 0,0 |
| Random Forest | 112 ± 1 | 137 ± 1 | 6,8 ± 0,0 | 6,8 ± 0,0 | 7,1 ± 0,1 |
| Gradient Boosting | 100 ± 0 | 100 ± 0 | 0,7 ± 0,0 | 0,8 ± 0,1 | 1,0 ± 0,1 |
| Logistic Regression | 100 ± 0 | 100 ± 0 | 0,0 ± 0,0 | 0,0 ± 0,0 | 2,8 ± 0,0 |
| Linear SVM | 100 ± 0 | 100 ± 0 | 0,0 ± 0,0 | 0,0 ± 0,0 | 2,8 ± 0,0 |
| Naive Bayes | 100 ± 0 | 100 ± 0 | 0,0 ± 0,0 | 0,0 ± 0,0 | 1,8 ± 0,1 |
| MLP (Keras) | 125 ± 0 | 138 ± 1 | 6,7 ± 0,4 | 6,5 ± 0,0 | 14,9 ± 0,2 |

CPU mesuré en lots, tous threads autorisés ; 100 % = un cœur occupé à plein. RAM mesurée avec 1 thread.

### Tableau 5 — Coût d'entraînement et taille de déploiement

| Modèle | Entraînement Kaggle (s) | Entraînement KaliLinuxVLoc (s) | Taille du fichier (Mo) |
| --- | --- | --- | --- |
| Decision Tree | 2,0 | 1,4 | 0,023 |
| Random Forest | 11,1 | 8,6 | 3,149 |
| Gradient Boosting | 51,1 | 38,8 | 0,134 |
| Logistic Regression | 1,6 | 2,1 | 0,001 |
| Linear SVM | 2,5 | 2,8 | 0,001 |
| Naive Bayes | 0,0 | 0,0 | 0,003 |
| MLP (Keras) | 13,4 | 10,5 | 0,228 |

Durée de fit() seul, une exécution.
