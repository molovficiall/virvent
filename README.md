# Virvent

The Virvent Project is a web-based End-to-End Encrypted chat and image-sharing project designed for simple anonymous chatting.

## Features:

- Anonymous usernames, no account required
- Simple invite/chat links for private rooms
- All messages are end-to-end encrypted (including images), using an Upstash for Redis database to serve content.
- Multi-chat workspace with locally saved room labels and pinning
- Optional shared display names (sent inside encrypted messages)
- QR invitations that encode the room link without the password
- Strong payload validation and AES-GCM authenticated encryption
- Simple UI
- Chat content disappears 5 minutes after being sent.

# Disclaimer:

This project does not guarantee complete anonymity at all. It only makes messages and content you upload into the chatroom anonymous when content is sent through the server; whatever you type or send may still be intercepted by your browser, keyloggers, or RATs. I only made this project because I myself do not trust many messaging platforms.

Project Finished (I may eventually add more features if I believe it is needed.


## Multi-chat and local privacy

The workspace can keep multiple rooms open in one browser tab. Room labels, pin state, and invite links are stored in local storage so they remain available after a restart. **Passwords, derived encryption keys, and decrypted message history are not persisted.** Each saved room must be unlocked again after a browser restart. While the app is open, message views and keys remain in memory to allow switching between unlocked rooms. Anyone with access to the same browser profile may be able to see saved room links and labels.

QR invitations contain only the room link, not the password. A recipient must still obtain the password separately. Treat the room link as private metadata and share it only with intended participants.

The current protocol continues to use PBKDF2-HMAC-SHA-256 (600,000 iterations), HKDF-SHA-256 domain-separated keys, and AES-256-GCM with a fresh 96-bit random IV and authenticated room-channel data. Existing room compatibility is preserved; payload validation is stricter, but this change does not claim to replace a security audit.
