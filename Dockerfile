# Usando Azul Zulu JDK 25
FROM azul/zulu-openjdk:25

# Diretório de trabalho dentro do container
WORKDIR /app

# Copiar apenas o jar já compilado
COPY target/auth-api-*.jar app.jar

# Expor porta da aplicação
EXPOSE 8080

# Comando de inicialização
CMD ["java", "-jar", "app.jar"]
