FROM python:3.12-alpine
RUN apk add --no-cache curl
WORKDIR /app
COPY server.py email_template.py index.html report.html terms.html privacy.html methodology.html checklist.html guide.html guide.pdf free-guide.html guide-cover.png guide-inside.png style.css app.js favicon.svg robots.txt sitemap.xml exporter.py entrypoint.sh /app/
RUN chmod +x /app/entrypoint.sh
COPY .well-known/security.txt /app/.well-known/security.txt
RUN adduser -D -u 10001 shipaudit && chown -R shipaudit:shipaudit /app
USER shipaudit
ENV PORT=80 VF_DB_PATH=/data/vibefort.db
EXPOSE 80
CMD ["/app/entrypoint.sh"]
