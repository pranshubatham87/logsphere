// An invitation token that arrived by email while the user was signed out. It is kept
// in memory only (a reload drops it) so it never touches storage or a URL.
let invitation = "";
export const setPendingInvitation = (token: string): void => {
  invitation = token;
};
export const getPendingInvitation = (): string => invitation;
export const clearPendingInvitation = (): void => {
  invitation = "";
};
