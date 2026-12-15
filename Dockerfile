# Starter — replace with your app. Every app is deployed listening on 8080
# (also handed to the container as $PORT, if your app prefers to read it) —
# not configurable, so there's nothing to keep in sync.
FROM nginx:alpine
# Ignition's build passes these in; they're baked into the page below.
ARG VERSION=dev
ARG GIT_SHA=unknown
ARG CHANNEL=local
COPY index.html /usr/share/nginx/html/index.html
RUN sed -i "s|__VERSION__|$VERSION|; s|__GIT_SHA__|$(printf '%s' "$GIT_SHA" | cut -c1-12)|; s|__CHANNEL__|$CHANNEL|" \
      /usr/share/nginx/html/index.html
COPY nginx.conf /etc/nginx/conf.d/default.conf
EXPOSE 8080
