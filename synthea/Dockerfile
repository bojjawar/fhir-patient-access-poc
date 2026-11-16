# Synthea synthetic patient generator (no local Java install needed).
FROM eclipse-temurin:17-jre
ADD https://github.com/synthetichealth/synthea/releases/download/master-branch-latest/synthea-with-dependencies.jar /opt/synthea.jar
WORKDIR /work
ENTRYPOINT ["java", "-jar", "/opt/synthea.jar"]
# Seeded for repeatable data: 25 living members in Ohio.
CMD ["-s", "42", "-p", "25", "Ohio"]
