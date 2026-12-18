# Rapport comparatif : résultats Colab (expérience 1) et mesures locales sous Kali (expérience 2)

*Projet IDS/IPS – jeu de données CICIDS2017 – décembre 2026*

## 1. Objet du rapport

Deux tableaux de résultats existent à ce stade du projet. Le premier vient de Colab : c'est là que les modèles ont été entraînés et évalués (expérience 1). Le second vient de la machine locale sous Kali : c'est là que le script `exp2_mesures.py` a mesuré le temps d'inférence, le CPU et la RAM (expérience 2).

Ce rapport les met côte à côte pour répondre à trois questions : qu'est-ce qui reste identique d'un environnement à l'autre, qu'est-ce qui change, et pourquoi ? La réponse compte pour la suite : elle montre quelles mesures on peut citer telles quelles dans le chapitre expérimental, et lesquelles dépendent de la machine.

## 2. Les deux environnements

|  | Colab | Kali (local) |
| --- | --- | --- |
| Rôle | Entraînement et évaluation | Mesures de ressources |
| Matériel | Serveur cloud, non documenté à ce jour | Intel Core i7-3667U 2,0 GHz, 2 cœurs physiques, 4 logiques, 8,2 Go de RAM |
| Système | Linux de Colab | Kali Linux, noyau 7.2.15 |
| Python | 3.13 | 3.13.15 |
| scikit-learn | 1.6.1 | 1.6.1 |
| Parallélisme | Aucune limite (Random Forest entraîné avec `n_jobs=-1`, threads par défaut pour les autres) | Un seul thread, imposé par le script |
| Données | `test.parquet` : 504 206 flux, 48 caractéristiques, scaler ajusté sur le train | Mêmes fichiers, copiés depuis le Drive |

La machine Kali est ancienne et modeste (processeur de 2012, 8 Go de RAM). Pour un sujet sur les réseaux universitaires aux ressources limitées, c'est plutôt un avantage : si un modèle tient ici, il tiendra ailleurs.

## 3. Tableau Colab (expérience 1)

| Modèle | Accuracy | Precision | Recall | F1 | FPR | FP | FN | Entraînement (s) | Inférence lot (ms/éch.) | Taille (Mo) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Logistic Regression | 0,9351 | 0,7324 | 0,9704 | 0,8347 | 7,21 % | 30 195 | 2 523 | 26,1 | 0,0001 | 0,001 |
| Decision Tree | 0,9990 | 0,9945 | 0,9994 | 0,9970 | 0,11 % | 467 | 51 | 86,4 | 0,0001 | 0,122 |
| Random Forest | 0,9990 | 0,9949 | 0,9991 | 0,9970 | 0,10 % | 437 | 78 | 150,1 | 0,0018 | 25,297 |
| Linear SVM | 0,9263 | 0,7053 | 0,9680 | 0,8161 | 8,22 % | 34 433 | 2 721 | 367,8 | 0,0001 | 0,001 |
| Naive Bayes | 0,6908 | 0,3523 | 0,9904 | 0,5197 | 37,00 % | 155 062 | 816 | 0,7 | 0,0003 | 0,002 |
| Gradient Boosting | 0,9988 | 0,9933 | 0,9998 | 0,9965 | 0,14 % | 574 | 20 | 29,3 | 0,0039 | 0,677 |

Le MLP (Keras) n'existe que dans cet environnement : Accuracy 0,9785, Precision 0,8902, Recall 0,9958, F1 0,9400, FPR 2,50 % (10 463 faux positifs, 360 faux négatifs), taille 0,346 Mo.

## 4. Tableau local (expérience 2)

| Modèle | Latence moy. (ms) | Médiane (ms) | p95 (ms) | Lot (ms/éch.) | CPU à 50 flux/s | RAM modèle (Mo) | RAM pendant prédictions (Mo) | Taille (Mo) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Logistic Regression | 0,507 | 0,463 | 0,707 | 0,0004 | 2,7 % | 5,86 | 6,03 | 0,0013 |
| Decision Tree | 0,586 | 0,504 | 1,081 | 0,0005 | 3,2 % | 11,33 | 11,37 | 0,1222 |
| Random Forest | 9,818 | 9,380 | 12,751 | 0,0213 | 49,3 % | 65,54 | 65,73 | 25,2965 |
| Linear SVM | 0,561 | 0,503 | 1,143 | 0,0003 | 3,0 % | 5,83 | 6,01 | 0,0011 |
| Naive Bayes | 0,596 | 0,517 | 0,876 | 0,0012 | 3,2 % | 0,11 | 0,16 | 0,0023 |
| Gradient Boosting | 5,205 | 4,638 | 6,910 | 0,0202 | 26,2 % | 15,59 | 15,68 | 0,6774 |

Les mesures de qualité (Accuracy, Precision, Recall, F1, FPR, FP, FN) ont aussi été recalculées sur Kali.

## 5. Comparaison point par point

### 5.1 La qualité de détection est strictement identique

Pour les six modèles, les nombres de faux positifs et de faux négatifs sont exactement les mêmes sur Colab et sur Kali. Exemples : Decision Tree 467 FP et 51 FN des deux côtés, Random Forest 437 et 78, Gradient Boosting 574 et 20.

Ce résultat est à la fois attendu et rassurant. Un modèle déjà entraîné n'a rien d'aléatoire : mêmes caractéristiques dans le même ordre, même scaler, même jeu de test et même version de scikit-learn (1.6.1) donnent les mêmes prédictions. L'égalité parfaite prouve donc que les fichiers `.joblib` ont traversé le transfert sans dégât, et que le prétraitement est reproduit à l'identique sur Kali. Si le scaler avait été mal appliqué ou la version de scikit-learn différente, ces douze nombres auraient bougé.

Conséquence pour le rapport : les métriques de détection de l'expérience 1 valent aussi pour l'expérience 2. Il n'y a pas à les présenter deux fois.

### 5.2 La taille des modèles est identique

Les tailles de fichier coïncident aux arrondis près (par exemple 25,297 Mo contre 25,2965 Mo pour le Random Forest). C'est normal : c'est le même fichier.

### 5.3 Le temps d'inférence, lui, change beaucoup

| Modèle | Colab (ms/éch.) | Kali, lot (ms/éch.) | Rapport |
| --- | --- | --- | --- |
| Logistic Regression | 0,0001 | 0,0004 | environ ×4 |
| Decision Tree | 0,0001 | 0,0005 | environ ×5 |
| Random Forest | 0,0018 | 0,0213 | environ ×12 |
| Linear SVM | 0,0001 | 0,0003 | environ ×3 |
| Naive Bayes | 0,0003 | 0,0012 | environ ×4 |
| Gradient Boosting | 0,0039 | 0,0202 | environ ×5 |

Les valeurs Colab à 0,0001 sont à la limite de la résolution d'affichage, donc les rapports des modèles légers sont des ordres de grandeur, pas des valeurs précises.

Quatre raisons expliquent l'écart.

1. **Le parallélisme.** Sur Colab, le Random Forest prédit avec `n_jobs=-1`, donc sur tous les cœurs disponibles, et le Gradient Boosting utilise les threads par défaut. Sur Kali, le script impose un seul thread. C'est la raison principale du ×12 du Random Forest : un ensemble de 100 arbres profite beaucoup du parallélisme, un arbre unique beaucoup moins.
2. **Le matériel.** Un processeur de 2012 à 2 cœurs face à un serveur cloud récent.
3. **La taille du lot.** Colab prédit les 504 206 lignes d'un coup, ce qui répartit les coûts fixes de chaque appel sur un très grand nombre d'échantillons. Kali mesure des lots de 1 000.
4. **La méthode.** La valeur de Colab est une mesure unique et indicative, faite avec `time.time()` autour d'un seul appel. Elle n'a jamais été conçue comme une mesure de performance.

Un détail instructif : l'ordre entre le Random Forest et le Gradient Boosting s'inverse. Sur Colab, le Gradient Boosting est plus lent (0,0039 contre 0,0018). Sur Kali en un seul thread, c'est le Random Forest qui est légèrement plus lent (0,0213 contre 0,0202). La suppression du parallélisme pénalise davantage le Random Forest, ce qui est cohérent avec la première raison.

### 5.4 Ce que seul Kali apporte

Trois mesures n'existent que sur la machine locale : la latence d'une prédiction unitaire, l'usage du CPU et l'usage de la RAM.

**La latence unitaire.** Elle simule ce que fera le prototype : un flux arrive, on le classe. Elle est de 0,5 à 0,6 ms pour les quatre modèles légers (LR, DT, SVM, NB), de 5,2 ms pour le Gradient Boosting et de 9,8 ms pour le Random Forest. Les quatre modèles légers sont presque indiscernables, car chaque appel à `predict` de scikit-learn coûte d'abord environ 0,5 ms de vérifications de format, quel que soit le modèle. La vraie différence de calcul n'apparaît qu'en mode lot (0,0003 à 0,0012 ms pour les modèles légers contre 0,02 ms pour RF et GB). C'est pourquoi il faut présenter les deux mesures.

**Le CPU.** Il suit la latence de façon prévisible : CPU ≈ latence × débit. Pour le Random Forest, 9,85 ms × 50 flux/s ≈ 49 % ; pour le Decision Tree, 0,63 ms × 50 ≈ 3,2 %. Cette cohérence est un bon contrôle de validité : les trois mesures (latence, CPU par prédiction, CPU en pourcentage) se recoupent.

En conséquence, avec une prédiction unitaire sur un seul cœur, la capacité théorique approximative (1 ÷ latence moyenne) est d'environ 1 700 flux/s pour le Decision Tree, 190 pour le Gradient Boosting et 100 pour le Random Forest. Cette dernière valeur est faible pour un réseau d'une certaine taille.

**La RAM.** La colonne « RAM modèle chargé » est celle à citer. La colonne « RAM processus total » (autour de 680 Mo) ne doit pas figurer dans les figures : elle inclut le jeu de test entier que le script de mesure charge en mémoire, pas le modèle.

### 5.5 Ce que seul Colab apporte

**Le temps d'entraînement.** Il dépend de la machine de Colab et n'a pas de sens pour le déploiement. Il est toutefois instructif : le Linear SVM a mis 368 s à s'entraîner pour finir parmi les moins bons modèles, alors que le Gradient Boosting n'a demandé que 29 s pour un F1 de 0,9965. Un coût d'entraînement élevé n'implique ni un bon modèle, ni un coût de déploiement élevé : le SVM pèse 1 ko et prédit en 0,56 ms.

**Le MLP.** Il n'a été entraîné que sous Keras et n'est pas mesuré sur Kali, car il demanderait TensorFlow. Il reste une référence dans le tableau, avec la réserve qu'il a été entraîné dans des conditions différentes (pondération des classes, lissage des étiquettes, fine-tuning).

### 5.6 La taille du fichier n'est pas la consommation de RAM

| Modèle | Taille du fichier (Mo) | RAM modèle chargé (Mo) |
| --- | --- | --- |
| Naive Bayes | 0,002 | 0,11 |
| Logistic Regression | 0,001 | 5,86 |
| Decision Tree | 0,122 | 11,33 |
| Gradient Boosting | 0,677 | 15,59 |
| Random Forest | 25,30 | 65,54 |

Le rapport entre les deux n'est pas constant. Un Decision Tree de 0,12 Mo occupe 11 Mo en mémoire, une Logistic Regression de 1 ko occupe près de 6 Mo. L'explication la plus probable est que la mesure de RAM inclut le chargement des modules de scikit-learn lors du premier accès au modèle, un coût fixe de quelques Mo. Il faut donc comparer les modèles entre eux plutôt que lire les valeurs absolues, et ne pas utiliser la taille du fichier comme substitut de la RAM.

### 5.7 Une leçon sur la validité des comparaisons

Le tableau de Colab a dû être recalculé. La première exécution utilisait des données non normalisées : la Logistic Regression avait alors un F1 de 0,6595 et un FPR de 14,14 %. Après application du scaler, elle passe à 0,8347 et 7,21 %. Les arbres, eux, n'ont presque pas bougé (Decision Tree : 464 faux positifs avant, 467 après ; Random Forest : 446 avant, 437 après), car ils ne dépendent pas de l'échelle des variables. Un contrôle de la moyenne et de l'écart-type des données a permis de détecter l'erreur. Cela justifie de garder ce contrôle dans tout script de comparaison.

## 6. La conclusion dépend de l'environnement de mesure

Sur Colab, le Random Forest paraît très bon marché (0,0018 ms par échantillon). Sur la machine locale, en un seul thread et en prédiction unitaire, il demande 9,8 ms par flux, occupe déjà la moitié d'un cœur à 50 flux/s et plafonne autour de 100 flux/s. Les deux mesures sont exactes ; elles répondent à deux questions différentes. La première dit ce que coûte le modèle sur un serveur puissant, la seconde ce qu'il coûte sur une machine modeste. Comme la question de recherche porte sur des ressources limitées, c'est la seconde qui fait foi, et c'est précisément la raison d'être de l'expérience 2.

Il existe une parade : traiter les flux par lots (0,0213 ms par échantillon sur Kali). Elle a un prix, car il faut attendre l'arrivée de plusieurs flux avant de décider, ce qui retarde le blocage. C'est un point à discuter dans l'expérience 3.

## 7. Synthèse unifiée

| Modèle | F1 | FPR | Colab, lot (ms) | Kali, lot (ms) | Kali, unitaire moy. (ms) | CPU (50 flux/s) | RAM modèle (Mo) | Taille (Mo) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Decision Tree | 0,9970 | 0,11 % | 0,0001 | 0,0005 | 0,586 | 3,2 % | 11,3 | 0,12 |
| Random Forest | 0,9970 | 0,10 % | 0,0018 | 0,0213 | 9,818 | 49,3 % | 65,5 | 25,3 |
| Gradient Boosting | 0,9965 | 0,14 % | 0,0039 | 0,0202 | 5,205 | 26,2 % | 15,6 | 0,68 |
| Logistic Regression | 0,8347 | 7,21 % | 0,0001 | 0,0004 | 0,507 | 2,7 % | 5,9 | 0,001 |
| Linear SVM | 0,8161 | 8,22 % | 0,0001 | 0,0003 | 0,561 | 3,0 % | 5,8 | 0,001 |
| Naive Bayes | 0,5197 | 37,00 % | 0,0003 | 0,0012 | 0,596 | 3,2 % | 0,1 | 0,002 |

## 8. Réponses provisoires aux questions de recherche

**QR1 : quels modèles légers sont les plus adaptés ?** Sur le plan de la détection, trois modèles sont au même niveau : Decision Tree, Random Forest et Gradient Boosting (F1 entre 0,9965 et 0,9970, FPR autour de 0,1 %). Les modèles linéaires et le Naive Bayes sont légers mais produisent beaucoup trop de fausses alarmes (7 à 37 %) pour un blocage automatique.

**QR2 : quel compromis entre précision, temps et ressources ?** À F1 égal, le Decision Tree est environ 17 fois plus rapide que le Random Forest (0,59 contre 9,82 ms), consomme environ 15 fois moins de CPU, environ 6 fois moins de RAM et pèse environ 207 fois moins. Face au Gradient Boosting, il est environ 9 fois plus rapide. Les modèles très légers ne gagnent qu'environ 0,08 ms sur lui en latence unitaire, au prix d'une détection fortement dégradée : l'échange n'est pas rentable. Le Decision Tree est donc le meilleur compromis, avec le Gradient Boosting comme alternative si l'on privilégie le rappel (20 attaques manquées seulement).

## 9. Limites et précautions

- **Mesure unique.** Les mesures de Kali proviennent d'une seule exécution, sur un portable dont la fréquence peut varier. Des moyennes et des écarts-types sur plusieurs exécutions rendraient les valeurs plus défendables.
- **Colab non documenté.** Le matériel de Colab n'est pas encore relevé. Le rapport doit le préciser, ou renoncer à citer les temps d'inférence de Colab.
- **Latence unitaire.** Elle comprend le surcoût fixe de scikit-learn ; elle ne représente pas la meilleure performance possible d'un modèle déployé autrement.
- **RAM.** Les valeurs absolues incluent des coûts de chargement ; seules les comparaisons entre modèles sont fiables.
- **Jeu de données.** Les scores quasi parfaits des arbres viennent d'un découpage aléatoire de CICIDS2017, où des flux très semblables se retrouvent dans le train et le test. Ils ne garantissent pas les mêmes performances sur le réseau réel de l'université.
- **MLP.** Entraîné dans des conditions différentes et non mesuré sur Kali, il n'est pas strictement comparable.

## 10. Pour compléter ce rapport

1. Relever le matériel de Colab avec `!lscpu | grep "Model name"`, `!nproc` et `!free -h`, et l'ajouter au tableau de la section 2.
2. Relancer les mesures de Kali trois fois pour obtenir des moyennes et des écarts-types.
3. Enregistrer les versions des bibliothèques avec `pip freeze > ids_ips/requirements_exp2.txt`.
4. Obtenir la décision de l'encadrant sur la place des modèles d'extension (SVM, Naive Bayes, Gradient Boosting, MLP) dans la comparaison principale.
