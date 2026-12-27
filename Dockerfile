FROM php:8.3-apache-trixie

LABEL org.opencontainers.image.source="https://github.com/pellle87/Wireguard-Portal"
LABEL org.opencontainers.image.description="WireGuard self-service VPN portal with Microsoft 365 sign-in"
LABEL org.opencontainers.image.licenses="AGPL-3.0"

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        wireguard-tools \
        qrencode \
        iptables \
        iproute2 \
        procps \
        curl \
        openssl \
        ca-certificates \
    && docker-php-ext-install pdo_mysql \
    && rm -rf /var/lib/apt/lists/*

ENV APACHE_DOCUMENT_ROOT=/var/www/wgportal/public
ENV WGPORTAL_DOCKER=1

COPY docker/apache-wgportal.conf /etc/apache2/conf-available/zz-wgportal.conf

RUN sed -ri 's!/var/www/html!${APACHE_DOCUMENT_ROOT}!g' /etc/apache2/sites-available/*.conf \
    && a2enconf zz-wgportal \
    && a2enmod headers \
    && a2dismod -f autoindex status \
    && (a2disconf serve-cgi-bin || true) \
    && mv "$PHP_INI_DIR/php.ini-production" "$PHP_INI_DIR/php.ini" \
    && { \
        echo 'expose_php = Off'; \
        echo 'display_errors = Off'; \
        echo 'session.cookie_httponly = 1'; \
        echo 'session.use_strict_mode = 1'; \
        echo 'session.use_only_cookies = 1'; \
    } > "$PHP_INI_DIR/conf.d/zz-wgportal.ini"

COPY --chown=root:root . /var/www/wgportal
COPY docker/entrypoint.sh /usr/local/bin/wgportal-entrypoint
COPY agent/wg-agent.sh /usr/local/sbin/wg-agent.sh

RUN chmod 755 /usr/local/bin/wgportal-entrypoint /usr/local/sbin/wg-agent.sh \
    && rm -f /var/www/wgportal/config.php

VOLUME ["/etc/wireguard", "/var/lib/wgportal-agent"]
EXPOSE 80 51820-51829/udp

ENTRYPOINT ["/usr/local/bin/wgportal-entrypoint"]
CMD ["apache2-foreground"]
