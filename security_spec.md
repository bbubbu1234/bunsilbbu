# Security Specification — Lost & Found Ledger (`/lostItems/{itemId}`)

## 1. Data Invariants
1. Every document in `/lostItems/{itemId}` MUST belong to an authenticated, email-verified user (`request.auth.token.email_verified == true`) whose UID matches `ownerId`.
2. Initial status on `create` MUST strictly be `'보관중'`.
3. `createdAt` and `updatedAt` MUST equal `request.time` on `create`.
4. Only one state transition is allowed on `update`: `'보관중'` -> `'반환 완료'`, modifying ONLY `['status', 'updatedAt']`, with `updatedAt == request.time`.
5. Once `status == '반환 완료'`, the document is terminally locked against further updates.
6. Document IDs (`itemId`) and `ownerId` MUST match `^[a-zA-Z0-9_\\-]+$` and stay within `1..128` characters.
7. All string fields (`itemName`, `category`, `foundLocation`) MUST enforce explicit `.size()` bounds matching `firebase-blueprint.json`.

## 2. The "Dirty Dozen" Attack Payloads
1. **Unauthenticated Read/Write**: Read or create `/lostItems/item1` with `auth == null` -> `PERMISSION_DENIED`.
2. **Unverified Email Write**: Create `/lostItems/item1` with `email_verified: false` -> `PERMISSION_DENIED`.
3. **Identity Spoofing on Create**: Create item with `ownerId: "victim-uid"` while signed in as `"attacker-uid"` -> `PERMISSION_DENIED`.
4. **Shadow/Ghost Field Injection**: Create item with an extra field `{ ..., isAdmin: true }` -> `PERMISSION_DENIED`.
5. **Status Shortcutting on Create**: Create item directly with `status: "반환 완료"` -> `PERMISSION_DENIED`.
6. **Client Timestamp Forgery**: Create item with client-supplied `createdAt` instead of `request.time` -> `PERMISSION_DENIED`.
7. **ID Poisoning**: Create `/lostItems/bad$id!` or 1500-char document ID -> `PERMISSION_DENIED`.
8. **Resource Exhaustion (1MB String)**: Create item with 5000-character `itemName` -> `PERMISSION_DENIED`.
9. **Cross-User Read/List Scraping**: List or get another user's `/lostItems/{itemId}` -> `PERMISSION_DENIED`.
10. **Immutable Field Tampering**: Update item trying to change `itemName`, `ownerId`, or `createdAt` -> `PERMISSION_DENIED`.
11. **Terminal State Revert**: Update an item already in `'반환 완료'` back to `'보관중'` -> `PERMISSION_DENIED`.
12. **Value Poisoning on Update**: Update `status` to `"arbitrary"` or a non-string value -> `PERMISSION_DENIED`.
