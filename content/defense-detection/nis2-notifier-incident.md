# Notifier un incident : 24 heures, 72 heures, un mois

Il est 3 h du matin, les serveurs sont chiffrés. Avec NIS 2, un compte à
rebours démarre en plus de la crise. Le tenir suppose d'avoir préparé
**avant** qui décide, qui écrit et où l'on déclare.

## Quel incident faut-il notifier ?

Pas toutes les alertes : seulement les incidents **importants** (article 23).
Un incident est important s'il a causé, ou **peut causer** :

- une perturbation opérationnelle grave des services ou une perte financière
  pour l'entité ;
- un dommage considérable, matériel ou non, à d'autres personnes.

« Peut causer » compte : on n'attend pas que les dégâts soient complets.

## Les échéances

| Échéance | Étape | Contenu |
|---|---|---|
| **24 heures** | Alerte précoce | Acte malveillant suspecté ? Impact possible dans un autre pays ? |
| **72 heures** | Notification | Première évaluation : gravité, impact, indicateurs de compromission disponibles |
| Sur demande | Rapport intermédiaire | Point de situation demandé par l'autorité |
| **Un mois** après la notification | Rapport final | Description détaillée, cause probable, mesures prises, impact transfrontière |

Trois pièges :

- les 24 et 72 heures partent toutes deux de la **prise de connaissance** de
  l'incident important. Elles ne s'additionnent pas ;
- ce sont des heures **calendaires** : le week-end compte ;
- si l'incident dure encore au bout d'un mois, on remet un rapport
  d'avancement, puis le rapport final un mois après la fin du traitement.

L'alerte précoce est volontairement courte. Un « nous ne savons pas encore »
honnête à 20 heures vaut mieux qu'un rapport parfait le cinquième jour.

## À qui le dire ?

- **L'ANSSI**, autorité compétente en France.
- **Les clients et usagers** qui peuvent être touchés, sans retard injustifié
  et lorsque c'est approprié.
- **La CNIL**, si des données personnelles sont violées et qu'un risque existe
  pour les personnes : 72 heures aussi, mais au titre du **RGPD**.

Notifier l'ANSSI **ne vaut pas** notification à la CNIL : ce sont deux
obligations, deux autorités, deux dossiers. S'y ajoutent selon les cas le dépôt
de plainte et l'assureur, dont le contrat fixe ses propres délais.

## Cas pratique : la régie des eaux

Une régie d'eau potable, entité essentielle, vit ce scénario :

| Moment | Fait |
|---|---|
| Vendredi 22 h 10 | Le SIEM signale des échecs de connexion en série sur le VPN |
| Samedi 6 h 40 | L'astreinte constate que des serveurs de supervision sont chiffrés |
| Samedi 7 h 00 | L'incident est qualifié d'important |
| Samedi 15 h 00 | On découvre l'exfiltration du fichier des abonnés |

Le délai NIS 2 part de samedi 7 h, quand l'entité sait qu'elle vit un incident
important. L'alerte de vendredi n'était qu'un signal parmi d'autres. La méthode
prudente consiste à retenir l'heure la plus tôt que l'on peut défendre, et à
**noter pourquoi**.

- **Alerte précoce** : au plus tard dimanche 7 h.
- **Notification** : au plus tard mardi 7 h.
- **CNIL** : la violation de données est connue samedi à 15 h, donc au plus tard
  mardi 15 h.
- **Rapport final** : un mois après la notification.

Pendant ce temps, les équipes isolent sans éteindre et préservent les preuves,
comme dans la leçon sur la réponse à incident. Le rapport final demandera la
cause probable : sans journaux conservés, personne ne pourra l'écrire.

## Se préparer

- Une **fiche réflexe** imprimée : critères, contacts, adresses de déclaration.
  Le wiki sera peut-être chiffré, lui aussi.
- Un **décideur d'astreinte** autorisé à notifier sans réunir un comité.
- Des **modèles** préremplis pour chaque étape.
- Une **main courante** horodatée en UTC, tenue dès la première minute.
- Un **exercice** par an, chronomètre en main.

## À retenir

- 24 heures pour alerter, 72 heures pour notifier, un mois ensuite pour le rapport final.
- Le compteur part de la prise de connaissance de l'incident important.
- ANSSI et CNIL : deux notifications distinctes.
- Une procédure jamais testée ne tiendra pas 24 heures.
