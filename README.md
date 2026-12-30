# Virvent
Anonymous, end-to-end encrypted chat. Messages vanish after 5 minutes.

## Deploy
1. Push these files to a GitHub repository.
2. In Vercel: **Add New → Project**, import the repo (preset: *Other*), Deploy.
3. In the project: **Storage** → add **Upstash for Redis** → connect it to the project.
4. **Redeploy** so the environment variables apply.

Local: `npx vercel link && npx vercel env pull && npx vercel dev`

## Security model
- AES-256-GCM in the browser; keys derived from the password (PBKDF2, 600k rounds).
- The password lives only in the URL fragment or is typed in; it is never sent to the server.
- The server sees: an opaque channel ID, padded ciphertext, IP addresses and timing.
- Not protected against: a host or repo owner serving altered code, or participants taking screenshots.

goober
