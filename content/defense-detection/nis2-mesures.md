# Les mesures exigées, et comment les prouver

NIS 2 ne donne pas une liste de produits à acheter. Elle demande des mesures
**appropriées et proportionnées** au risque, à la taille de l'entité et à la
gravité possible d'un incident. Et elle commence par la direction.

## La direction en première ligne (article 20)

Les organes de direction doivent :

- **approuver** les mesures de gestion du risque cyber ;
- **superviser** leur mise en œuvre ;
- **se former**.

Ils peuvent être tenus responsables des manquements. « C'est l'affaire du
service informatique » n'est donc plus une réponse. Pour un RSSI, c'est un
levier : un risque refusé ou accepté l'est désormais par écrit, au bon niveau.

## Les dix familles de mesures (article 21)

Voici le socle minimal, avec un exemple de ce que Bastion, la plateforme que tu
utilises, montre pour chacune. Bastion n'est pas une entité régulée : c'est un
exemple technique. Une ligne « hors du code » est aussi une information.

| Mesure exigée | Ce que Bastion montre |
|---|---|
| a) Analyse de risque et politique de sécurité | `docs/threat-model.md`, risques acceptés compris |
| b) Gestion des incidents | `docs/runbook.md`, alertes testées, journal d'audit |
| c) Continuité : sauvegardes, reprise, gestion de crise | Hors du code : à organiser par l'exploitant |
| d) Chaîne d'approvisionnement | Actions épinglées par SHA, SBOM, images signées |
| e) Sécurité du développement et gestion des vulnérabilités | CodeQL, Semgrep, OSV-Scanner, `SECURITY.md` |
| f) Évaluation de l'efficacité des mesures | Tests de cas d'abus, DAST à chaque changement |
| g) Hygiène informatique et formation | Cette plateforme |
| h) Cryptographie | AES-256-GCM, clés maîtres dans un KMS |
| i) Ressources humaines, contrôle d'accès, gestion des actifs | Requêtes limitées au propriétaire, moindre privilège ; les RH sont hors du code |
| j) Authentification multifacteur, communications sécurisées | TOTP et passkeys ; les communications d'urgence sont hors du code |

## La mesure que l'on oublie : les fournisseurs

La mesure **d)** surprend souvent. Un attaquant qui vise une cible bien
défendue passe par un maillon plus faible : l'infogérant, l'éditeur, une
dépendance logicielle. Concrètement :

1. **recenser** les fournisseurs qui ont un accès ou dont dépend un service ;
2. **classer** selon l'impact s'ils sont compromis ou indisponibles ;
3. **contractualiser** : MFA, délai de signalement d'un incident, droit d'audit ;
4. **vérifier** et couper les accès devenus inutiles.

## Le référentiel français : ReCyF

L'ANSSI a publié en mars 2026 une version de travail du **Référentiel Cyber
France** (ReCyF) : **20 objectifs de sécurité**, du recensement des systèmes à
leur supervision. Selon cette version, les cinq derniers ne visent que les
entités essentielles : c'est la **proportionnalité** en pratique.

Ce texte peut encore changer avec les décrets. Il sert dès maintenant de grille
pour mesurer ses écarts, mais ne le présente pas comme une obligation définitive.

Pour certains acteurs du numérique (cloud, centres de données, DNS, infogérance…),
les exigences techniques viennent d'un règlement européen, directement
applicable : le **règlement d'exécution (UE) 2024/2690**.

## Une mesure sans preuve n'existe pas

Lors d'un contrôle, « nous faisons des sauvegardes » ne suffit pas :

| Affirmation | Preuve recevable |
|---|---|
| « Nous sauvegardons » | Compte rendu daté d'un test de **restauration** |
| « Le MFA est partout » | Export des comptes, exceptions justifiées et datées |
| « Nous corrigeons les failles » | Délai mesuré entre la publication et le correctif |
| « La direction est impliquée » | Procès-verbal d'approbation, attestation de formation |

C'est le principe de Bastion : une affirmation de sécurité vaut par le code qui
la porte et par le test qui essaie de la casser.

## À retenir

- La direction approuve, supervise et se forme : ce n'est pas délégable.
- Dix familles de mesures, proportionnées au risque ; les fournisseurs en font partie.
- ReCyF donne la grille française, encore en version de travail fin 2026.
- Chaque mesure doit laisser une preuve datée.
