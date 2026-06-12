FROM node:18-alpine

# Create non-root user
RUN addgroup -g 1001 -S nodejs && \
    adduser -S nodejs -u 1001 -G nodejs

WORKDIR /app

# Copy files with correct ownership
COPY package.json package-lock.json* ./
RUN npm install --omit=dev

COPY index_secured.js auth.js crypto-utils.js kafka.js redis-session.js index_secured.html ./

# Change ownership to non-root user
RUN chown -R nodejs:nodejs /app

# Switch to non-root user
USER nodejs

EXPOSE 3000
CMD ["node", "index_secured.js"]
