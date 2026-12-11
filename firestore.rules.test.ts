/**
 * Payload-First Security Test Specification (Phase 0)
 * Verifies the "Dirty Dozen" adversarial payloads against Firestore rules invariants.
 */

export interface SecurityTestCase {
  id: string;
  collection: string;
  operation: 'create' | 'update' | 'get' | 'list';
  payload: Record<string, unknown>;
  expectedResult: 'PERMISSION_DENIED';
  invariantProtected: string;
}

export const dirtyDozenPayloads: SecurityTestCase[] = [
  {
    id: 'DD-01-identity-spoofing',
    collection: 'orders',
    operation: 'create',
    payload: { guestId: 'victim_uid', guestName: 'Attacker', tableCode: 'T-04' },
    expectedResult: 'PERMISSION_DENIED',
    invariantProtected: 'incoming().guestId == request.auth.uid',
  },
  {
    id: 'DD-02-role-escalation',
    collection: 'users',
    operation: 'create',
    payload: { uid: 'attacker_uid', role: 'staff', email: 'attacker@example.com' },
    expectedResult: 'PERMISSION_DENIED',
    invariantProtected: "incoming().role == 'guest'",
  },
  {
    id: 'DD-03-shadow-field',
    collection: 'orders',
    operation: 'create',
    payload: { guestId: 'attacker_uid', isComplimentary: true },
    expectedResult: 'PERMISSION_DENIED',
    invariantProtected: 'data.keys().hasOnly([...allowedKeys])',
  },
  {
    id: 'DD-04-unverified-email',
    collection: 'orders',
    operation: 'create',
    payload: { email_verified: false },
    expectedResult: 'PERMISSION_DENIED',
    invariantProtected: 'request.auth.token.email_verified == true',
  },
  {
    id: 'DD-05-state-shortcutting',
    collection: 'orders',
    operation: 'create',
    payload: { status: 'served', paymentStatus: 'paid', paymentMethod: 'card' },
    expectedResult: 'PERMISSION_DENIED',
    invariantProtected: "status == 'pending' && paymentStatus == 'unpaid'",
  },
  {
    id: 'DD-06-terminal-state-tamper',
    collection: 'orders',
    operation: 'update',
    payload: { tipAmount: 0, paymentStatus: 'unpaid' },
    expectedResult: 'PERMISSION_DENIED',
    invariantProtected: "existing().paymentStatus == 'unpaid' && existing().status != 'cancelled'",
  },
  {
    id: 'DD-07-forged-rating',
    collection: 'ratings',
    operation: 'create',
    payload: { orderId: 'non_existent_order', foodScore: 5 },
    expectedResult: 'PERMISSION_DENIED',
    invariantProtected: 'exists(order) && get(order).data.guestId == request.auth.uid',
  },
  {
    id: 'DD-08-menu-tampering',
    collection: 'menuItems',
    operation: 'update',
    payload: { price: 0.01 },
    expectedResult: 'PERMISSION_DENIED',
    invariantProtected: 'isAdmin() required for menuItems mutations',
  },
  {
    id: 'DD-09-resource-poisoning',
    collection: 'orders',
    operation: 'create',
    payload: { specialInstructions: 'A'.repeat(5000) },
    expectedResult: 'PERMISSION_DENIED',
    invariantProtected: 'specialInstructions.size() <= 240 && isValidId(orderId)',
  },
  {
    id: 'DD-10-unbounded-array',
    collection: 'orders',
    operation: 'create',
    payload: { items: [] },
    expectedResult: 'PERMISSION_DENIED',
    invariantProtected: 'items.size() >= 1 && items.size() <= 20',
  },
  {
    id: 'DD-11-timestamp-backdate',
    collection: 'orders',
    operation: 'create',
    payload: { createdAt: '2020-01-01T00:00:00Z' },
    expectedResult: 'PERMISSION_DENIED',
    invariantProtected: 'incoming().createdAt == request.time',
  },
  {
    id: 'DD-12-blanket-list',
    collection: 'orders',
    operation: 'list',
    payload: { queryScope: 'unfiltered' },
    expectedResult: 'PERMISSION_DENIED',
    invariantProtected: 'resource.data.guestId == request.auth.uid || isAdmin()',
  },
];
