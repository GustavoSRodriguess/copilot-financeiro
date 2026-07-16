# Imagem base: Python enxuto (slim = sem pacotes extras do SO)
FROM python:3.12-slim

# Diretório de trabalho DENTRO do container. Todo comando roda a partir daqui.
WORKDIR /app

# Copia só o requirements PRIMEIRO e instala.
# Por que antes do resto do código? Cache de camadas: enquanto o requirements
# não mudar, o Docker reaproveita essa camada e não reinstala tudo a cada build.
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Agora sim copia o código. (Em dev isso é sobrescrito pelo volume do compose.)
COPY . .

# Comando que sobe o servidor.
# --host 0.0.0.0  -> escuta em todas as interfaces (senão o container não é acessível de fora)
# --reload        -> reinicia ao detectar mudança nos arquivos (hot reload)
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--reload"]
