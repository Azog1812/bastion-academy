# Contrôles, sanctions et plan de mise en conformité

Tu sais qui est concerné, ce qui est exigé et comment notifier. Reste la
question que posera ta direction : que risque-t-on, et par où commence-t-on ?

## Deux régimes de contrôle

| | Entité essentielle | Entité importante |
|---|---|---|
| **Contrôle** | À tout moment, même sans indice : inspections, audits réguliers | Après coup, si des éléments suggèrent un manquement |
| **Amende maximale** | 10 M€ ou 2 % du chiffre d'affaires annuel mondial | 7 M€ ou 1,4 % du chiffre d'affaires annuel mondial |

C'est le montant **le plus élevé** des deux qui sert de plafond. Pour un groupe
essentiel qui réalise 2 milliards d'euros, le plafond est donc de 40 M€, pas 10.

Les **obligations** de fond sont les mêmes pour les deux catégories : ce sont le
contrôle, le plafond et le niveau d'exigence proportionné qui changent.

L'amende n'est pas le premier outil : avertissement, injonction, publication du
manquement viennent souvent avant. Pour une entité essentielle qui n'obéit pas,
un dirigeant peut être **temporairement interdit** d'exercer ses fonctions.

## Les choix français

- L'ANSSI contrôle ; une **commission des sanctions** distincte prononce les
  amendes. Celui qui enquête n'est pas celui qui juge.
- L'État et les collectivités territoriales **n'encourent pas d'amende**
  administrative, mais leurs obligations demeurent.
- Si la **CNIL** a déjà infligé une amende pour les mêmes faits, la commission
  n'en ajoute pas une seconde.

## Un plan en six étapes

1. **Se qualifier.** Secteur, taille, filiales : essentielle, importante ou hors
   champ ? Écrire le raisonnement, même si la réponse est « non concerné ».
2. **S'enregistrer** auprès de l'ANSSI. Un pré-enregistrement est ouvert sur
   son portail MesServicesCyber.
3. **Cartographier** les services rendus, les systèmes qui les portent et les
   fournisseurs dont ils dépendent. On ne protège pas ce qu'on ignore.
4. **Mesurer les écarts** avec ReCyF ou les dix mesures de l'article 21.
5. **Faire approuver** par la direction un plan daté, chiffré, avec un responsable
   par action et les risques acceptés.
6. **Exécuter, prouver, recommencer** : tests, indicateurs, revue annuelle.

## Exercice : par quoi commencer ?

Une entreprise agroalimentaire de 180 salariés réalise 40 M€ de chiffre
d'affaires. Son audit relève quatre écarts :

| Écart | Risque |
|---|---|
| Pas de MFA sur le VPN ni sur les comptes administrateurs | Un mot de passe volé suffit pour entrer |
| Sauvegardes jamais restaurées, joignables depuis le domaine | Un rançongiciel les chiffre aussi |
| Politique de sécurité datant de 2019 | Document obsolète |
| Aucune procédure de notification | Échéance des 24 heures intenable |

Elle dépasse 50 salariés, dans un secteur de l'annexe II : c'est une **entité
importante**. L'ordre raisonnable :

1. le **MFA** et une **sauvegarde hors ligne testée** : quelques semaines, et les
   deux scénarios les plus probables perdent l'essentiel de leur impact ;
2. la **fiche de notification** : quelques jours de travail, presque gratuite ;
3. la **politique**, réécrite à partir de ce qui est réellement fait.

Commencer par le document serait le réflexe « conformité ». Commencer par ce
qui arrête l'attaquant est le réflexe « sécurité », et il produit aussi les
meilleures preuves.

## Et pour ta carrière ?

Des milliers d'organisations doivent traduire ce texte en mesures techniques.
Savoir relier « article 21, point j » à une passkey qui refuse un site
d'hameçonnage, et « article 23 » à une alerte bien écrite dans un SIEM, est
précisément ce qui manque entre les juristes et les équipes techniques.

## À retenir

- Essentielle : contrôle à tout moment, 10 M€ ou 2 %. Importante : contrôle a posteriori, 7 M€ ou 1,4 %.
- Le plafond est le plus élevé des deux montants.
- Se qualifier, s'enregistrer, cartographier, mesurer, approuver, exécuter.
- Prioriser par le risque réel, puis documenter ce que l'on fait vraiment.
