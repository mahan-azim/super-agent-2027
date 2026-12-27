FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app.py account.html account.js portal.css oauth_admin.html oauth_admin.js storage_node.py start.py ./
EXPOSE 8080 8081
CMD ["python","start.py"]
