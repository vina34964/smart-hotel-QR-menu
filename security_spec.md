# Security Specification — Maison Aurelia Smart QR Ordering

## 1. Data Invariants
1. **Identity Integrity**: Users can only create/read their own `/users/{userId}` document (`request.auth.uid == userId`), and can never self-assign `role: 'staff'`.
2. **PII Isolation**: Emails and auth metadata live exclusively in `/users/{userId}` and `/admins/{adminId}`. Public `/ratings` and `/orders` contain only display first names (`guestName`) and opaque UIDs (`guestId`).
3. **Catalog Protection**: `/menuItems` and `/tables` are publicly readable only when `isPublished == true` / `isActive == true`, and writable exclusively by verified admins (`isAdmin()`).
4. **Order Ownership & State Integrity**: Guests can only create `/orders` where `guestId == request.auth.uid`, `status == 'pending'`, `paymentStatus == 'unpaid'`, `paymentMethod == 'unpaid'`, and `createdAt == request.time`. Guests can only read/list their own orders unless `isAdmin()`.
5. **Action-Based Updates & Terminal State Locking**: Guests may settle an unpaid, non-cancelled order (`paymentStatus: 'unpaid' -> 'paid'`) or cancel a `pending`, `unpaid` order (`status: 'pending' -> 'cancelled'`). Once `paymentStatus == 'paid'` or `status == 'cancelled'`, non-admins cannot modify the order.
6. **Verified Rating Referential Integrity**: Every `/ratings/{ratingId}` create MUST verify `exists(/databases/$(database)/documents/orders/$(incoming().orderId))` and `get(...).data.guestId == request.auth.uid`, preventing fabricated reviews or rating someone else's order.
7. **Strict Timestamp & Boundary Enforcement**: All `createdAt`/`updatedAt` timestamps must equal `request.time`, all strings enforce `.size() <= maxLength`, all IDs match `^[a-zA-Z0-9_\-]+$`, and arrays are strictly bounded (`dietaryTags <= 4`, `items` 1..20).

## 2. The "Dirty Dozen" Adversarial Payloads
1. **Identity Spoofing on Order**: Authenticated guest A submits an order with `guestId: "guest_B_uid"`. Expected: `PERMISSION_DENIED`.
2. **Privilege Escalation on User Profile**: Authenticated guest creates `/users/{uid}` with `role: "staff"`. Expected: `PERMISSION_DENIED`.
3. **Shadow Field Injection**: Guest submits an order with an extra undeclared field `isComplimentary: true`. Expected: `PERMISSION_DENIED`.
4. **Unverified Email Write**: User with `email_verified: false` attempts to create an order or rating. Expected: `PERMISSION_DENIED`.
5. **State Shortcutting on Order Create**: Guest creates an order with `status: "served"` or `paymentStatus: "paid"`. Expected: `PERMISSION_DENIED`.
6. **Post-Settlement Tampering**: Guest tries to alter `tipAmount` or `status` after `paymentStatus == "paid"`. Expected: `PERMISSION_DENIED`.
7. **Orphaned / Forged Rating**: Guest creates a rating referencing a non-existent `orderId` or another guest's `orderId`. Expected: `PERMISSION_DENIED`.
8. **Menu Tampering**: Non-admin user attempts to update a menu item price to `0.01`. Expected: `PERMISSION_DENIED`.
9. **Resource Exhaustion / ID Poisoning**: Client writes to `/orders/{1500_char_id}` or injects a 5KB string into `specialInstructions`. Expected: `PERMISSION_DENIED`.
10. **Unbounded Array Attack**: Client submits an order with `items: []` or 50 items (`> 20`), or `items[0]` missing `price`. Expected: `PERMISSION_DENIED`.
11. **Timestamp Backdating**: Client submits `createdAt` from yesterday instead of `serverTimestamp()`. Expected: `PERMISSION_DENIED`.
12. **Blanket List Scraping**: Non-admin executes an unscoped `list` on `/orders` or `/users` without `guestId == request.auth.uid`. Expected: `PERMISSION_DENIED`.
