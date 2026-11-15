# Contribuer — IoMT ECC

Ce guide aide à proposer des corrections reproductibles pour ce projet académique.

## Signaler un problème

Décrire le comportement observé, le résultat attendu et les étapes pour reproduire le problème. Indiquer les versions des outils utilisés et joindre un exemple minimal lorsque cela est possible.

## Vérifications adaptées au projet

- Préciser la variante testée : `src/iomt_ecc_app.py` ou `src/Simulation.py`.
- Pour un changement de chiffrement, vérifier un aller-retour complet, puis le rejet d’un message altéré et d’une mauvaise clé.
- Décrire les paramètres et les unités des mesures de performance ; ne pas conclure à partir d’un seul temps d’exécution.
- Conserver la mention du stockage IPFS simulé tant qu’aucune intégration réelle n’est implémentée et vérifiée.
- Vérifier les deux interfaces si une correction doit leur être commune et documenter les différences volontaires.

## Proposer une modification

Créer une branche dédiée, limiter chaque commit à un changement cohérent et décrire sa motivation. Dans la demande de fusion, préciser les vérifications réalisées, leur résultat et les limites restantes. Actualiser la documentation lorsque le comportement ou les prérequis changent.
