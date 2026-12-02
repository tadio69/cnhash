# cnhash

cnhash est un service REST de hachage cryptographique SHA-256, écrit en Java avec Spring Boot et Maven. Il repose sur une implémentation propre de SHA-256 (classe `Sha256`), validée par les vecteurs de test du NIST et comparée à celle de la JVM à chaque build.

Le projet permet de calculer le hash d'une entrée (encodée en UTF-8), de vérifier un hash, et d'illustrer les propriétés d'une fonction de hachage :

* **Irréversibilité** : il est pratiquement impossible de retrouver l'entrée d'origine à partir du hash.
* **Résistance aux collisions** : il est pratiquement impossible de trouver deux entrées différentes qui produisent le même hash.
* **Effet avalanche** : une petite variation de l'entrée change complètement le hash.
* **Déterminisme** : la même entrée produit toujours le même hash.

> SHA-256 n'est pas adapté au stockage de mots de passe (trop rapide). Le hachage de mots de passe (salage, Argon2) est prévu pour une version ultérieure.

## Modules

* `core` : logique métier en Java pur, sans Spring (`Sha256`, services de hachage et de vérification).
* `api` : couche REST (contrôleurs, DTO, persistance). C'est une bibliothèque, sans classe de démarrage.
* `cnhash-app` : assemblage de l'application (`CnhashApplication`, fichiers `application*.yaml`). C'est lui qui produit le jar exécutable.

Dépendances : `cnhash-app → api → core`, jamais l'inverse.

## Structure

```
cnhash/
├─ pom.xml            # POM parent
├─ core/              # Module core
│  ├─ pom.xml
│  └─ src/main/java/...
├─ api/               # Module API
│  ├─ pom.xml
│  └─ src/main/java/...
└─ cnhash-app/        # Module de démarrage
   ├─ pom.xml
   └─ src/main/
      ├─ java/...
      └─ resources/   # application.yaml, application-dev.yaml, application-prod.yaml
```

## Prérequis

* Java 21
* PostgreSQL 16, avec une base `cnhashdb`
* Les variables d'environnement `DB_USER` et `DB_PASSWORD` (jamais versionnées)
* (Optionnel) Postman ou un autre client REST

Maven n'a pas besoin d'être installé : le wrapper `mvnw` est fourni.

## Configuration

Trois profils Spring sont disponibles : `dev` (par défaut), `test` et `prod`. Pour en choisir un autre :

    --spring.profiles.active=prod

Les identifiants de la base viennent des variables d'environnement. Sous PowerShell :

    $env:DB_USER="votre_utilisateur"
    $env:DB_PASSWORD="votre_mot_de_passe"

## Build et tests

À la racine du projet :

    ./mvnw clean verify

Cela compile les trois modules et exécute tous les tests (les tests de `cnhash-app` ont besoin des variables `DB_USER` et `DB_PASSWORD`).

## Lancer l'application

Après le build :

    java -jar cnhash-app/target/cnhash-app-0.0.1-SNAPSHOT.jar

Ou depuis `cnhash-app` : `../mvnw spring-boot:run`

L'application écoute sur http://localhost:8081. Vérification : http://localhost:8081/actuator/health doit répondre `{"status":"UP"}`.

## Dépendances principales

* Spring Boot 3.5.11
* PostgreSQL (pilote JDBC)
* JUnit 5
* Lombok (module `api`)

## Prochaines étapes

* `HashService` et `VerificationService` dans `core`
* Endpoints `POST /api/v1/hash` et `POST /api/v1/hash/verify`
* Authentification par clé API
* Journal d'audit, limitation de débit
* Documentation Swagger

## Contact

Projet créé par Dubois Roger Chijou Nengou, duro.chijou@gmail.com