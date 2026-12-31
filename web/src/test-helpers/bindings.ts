import type { AuthClient, PublicKeyCredentialJSON, RemovalOptions } from "../client.js";
import type { AuthResult } from "../transport.js";
import type {
  CodeRequest,
  FactorRemovalRequest,
  SecondFactorProof,
  SetPasswordRequest,
  StepUpCodeRequest,
} from "../wire.js";

export const CEREMONY = "cer-1";
export const credential = {
  id: "Y3JlZA",
  rawId: "Y3JlZA",
  type: "public-key",
  response: { clientDataJSON: "e30", authenticatorData: "AA", signature: "AA" },
  clientExtensionResults: {},
} as unknown as PublicKeyCredentialJSON;

// removalArgs is a removal body as the proof and the option the client's methods take.
function removalArgs(b: FactorRemovalRequest): [SecondFactorProof | undefined, RemovalOptions] {
  const { end_other_sessions, ...proof } = b;
  const arm = Object.keys(proof).length === 0 ? undefined : (proof as SecondFactorProof);
  return [arm, { endOtherSessions: end_other_sessions === true }];
}

type Call = (c: AuthClient, body: never) => Promise<AuthResult<unknown>>;

export interface Binding {
  readonly method: keyof AuthClient;
  readonly call: Call;
  // A WebAuthn finish route: the body is the browser's credential JSON, not a wire type.
  readonly credential?: true;
  // The query a route requires, which the call sends.
  readonly search?: string;
  // The fixture the route answers when it is not its response type's own: a registration
  // begin answers creation options (WebAuthn L3 §5.1.8).
  readonly answer?: string;
}

export const CREATION = "CeremonyResponse.creation";

// The one hand-written part: which client method serves which accesshttp route. Path
// parameters are 7 and "password"; a body argument is the route's request fixture.
export const bindings: Readonly<Record<string, Binding>> = {
  authState: { method: "state", call: (c) => c.state() },
  authSetupPassword: { method: "setupPassword", call: (c, b) => c.setupPassword(b) },
  authLoginTask: { method: "loginTask", call: (c) => c.loginTask() },
  authLoginPassword: { method: "loginPassword", call: (c, b) => c.loginPassword(b) },
  authLoginCode: {
    method: "loginCode",
    call: (c, b: CodeRequest) => c.loginCode(b.ticket, b.code),
  },
  authLoginSecondPasskeyBegin: {
    method: "loginSecondPasskeyBegin",
    call: (c, b) => c.loginSecondPasskeyBegin(b),
  },
  authLoginSecondPasskeyFinish: {
    method: "loginSecondPasskeyFinish",
    call: (c) => c.loginSecondPasskeyFinish(CEREMONY, credential),
    credential: true,
  },
  authLoginRecoveryCode: {
    method: "loginRecoveryCode",
    call: (c, b: CodeRequest) => c.loginRecoveryCode(b.ticket, b.code),
  },
  authPasswordForgot: { method: "passwordForgot", call: (c, b) => c.passwordForgot(b) },
  authLoginLink: { method: "loginLink", call: (c, b) => c.loginLink(b) },
  authLoginSetPassword: {
    method: "loginSetPassword",
    call: (c, b: SetPasswordRequest) =>
      c.loginSetPassword(b.ticket, b.password, { keepKeys: b.keep_keys === true }),
  },
  authLoginSetPasskeyBegin: {
    method: "loginSetPasskeyBegin",
    call: (c, b) => c.loginSetPasskeyBegin(b),
    answer: CREATION,
  },
  authLoginSetPasskeyFinish: {
    method: "loginSetPasskeyFinish",
    call: (c) => c.loginSetPasskeyFinish(CEREMONY, credential),
    credential: true,
  },
  authPendingTOTPBegin: { method: "pendingTOTPBegin", call: (c, b) => c.pendingTOTPBegin(b) },
  authPendingTOTPFinish: {
    method: "pendingTOTPFinish",
    call: (c, b: CodeRequest) => c.pendingTOTPFinish(b.ticket, b.code),
  },
  authPendingPasskeyBegin: {
    method: "pendingPasskeyBegin",
    call: (c, b) => c.pendingPasskeyBegin(b),
    answer: CREATION,
  },
  authPendingPasskeyFinish: {
    method: "pendingPasskeyFinish",
    call: (c) => c.pendingPasskeyFinish(CEREMONY, credential),
    credential: true,
  },
  authLoginPasskeyBegin: { method: "loginPasskeyBegin", call: (c) => c.loginPasskeyBegin() },
  authLoginPasskeyFinish: {
    method: "loginPasskeyFinish",
    call: (c) => c.loginPasskeyFinish(CEREMONY, credential),
    credential: true,
  },
  authLogout: { method: "logout", call: (c) => c.logout() },
  authOIDCStartSignIn: { method: "oidcStartSignIn", call: (c, b) => c.oidcStartSignIn(b) },
  authOIDCStartLink: { method: "oidcStartLink", call: (c, b) => c.oidcStartLink(b) },
  authOIDCStartStepUp: { method: "oidcStartStepUp", call: (c, b) => c.oidcStartStepUp(b) },
  authOIDCStartConfirm: { method: "oidcStartConfirm", call: (c, b) => c.oidcStartConfirm(b) },
  authOIDCStartRecover: { method: "oidcStartRecover", call: (c) => c.oidcStartRecover() },
  authInviteAcceptOIDC: { method: "inviteAcceptOIDC", call: (c, b) => c.inviteAcceptOIDC(b) },
  authOIDCPending: { method: "oidcPending", call: (c) => c.oidcPending() },
  authOIDCCreatePending: {
    method: "oidcCreatePending",
    call: (c, b) => c.oidcCreatePending(b),
  },
  authOIDCLinkByAdmin: { method: "oidcLinkByAdmin", call: (c, b) => c.oidcLinkByAdmin(b) },
  authOIDCLinkPending: { method: "oidcLinkPending", call: (c, b) => c.oidcLinkPending(b) },
  authOIDCUnlink: { method: "oidcUnlink", call: (c) => c.oidcUnlink() },
  authInviteAcceptPassword: {
    method: "inviteAcceptPassword",
    call: (c, b) => c.inviteAcceptPassword(b),
  },
  authInviteAcceptPasskeyBegin: {
    method: "inviteAcceptPasskeyBegin",
    call: (c, b) => c.inviteAcceptPasskeyBegin(b),
    answer: CREATION,
  },
  authInviteAcceptPasskeyFinish: {
    method: "inviteAcceptPasskeyFinish",
    call: (c) => c.inviteAcceptPasskeyFinish(CEREMONY, credential),
    credential: true,
  },
  authRegisterPassword: { method: "registerPassword", call: (c, b) => c.registerPassword(b) },
  authRegisterPasskeyBegin: {
    method: "registerPasskeyBegin",
    call: (c, b) => c.registerPasskeyBegin(b),
    answer: CREATION,
  },
  authRegisterPasskeyFinish: {
    method: "registerPasskeyFinish",
    call: (c) => c.registerPasskeyFinish(CEREMONY, credential),
    credential: true,
  },
  authMe: { method: "me", call: (c) => c.me() },
  authProfile: { method: "updateProfile", call: (c, b) => c.updateProfile(b) },
  authAddressBegin: { method: "addressBegin", call: (c, b) => c.addressBegin(b) },
  authAddressFinish: { method: "addressFinish", call: (c, b) => c.addressFinish(b) },
  authStepUpPassword: { method: "stepUpPassword", call: (c, b) => c.stepUpPassword(b) },
  authStepUpCode: {
    method: "stepUpCode",
    call: (c, b: StepUpCodeRequest) => c.stepUpCode(b.code),
  },
  authTOTPBegin: { method: "beginTOTP", call: (c) => c.beginTOTP() },
  authTOTPFinish: { method: "finishTOTP", call: (c, b) => c.finishTOTP(b) },
  authTOTPRemove: {
    method: "removeTOTP",
    call: (c, b: FactorRemovalRequest) => c.removeTOTP(...removalArgs(b)),
  },
  authRecoveryCodeRegenerate: {
    method: "regenerateRecoveryCode",
    call: (c, b) => c.regenerateRecoveryCode(b),
  },
  authStepUpPasskeyBegin: { method: "stepUpPasskeyBegin", call: (c) => c.stepUpPasskeyBegin() },
  authStepUpPasskeyFinish: {
    method: "stepUpPasskeyFinish",
    call: (c) => c.stepUpPasskeyFinish(CEREMONY, credential),
    credential: true,
  },
  authPasswordSet: { method: "setPassword", call: (c, b) => c.setPassword(b) },
  authPasswordRemove: { method: "removePassword", call: (c, b) => c.removePassword(b) },
  authPasskeys: { method: "passkeys", call: (c) => c.passkeys() },
  authPasskeyRegisterBegin: {
    method: "passkeyRegisterBegin",
    call: (c, b) => c.passkeyRegisterBegin(b),
    answer: CREATION,
  },
  authPasskeyRegisterFinish: {
    method: "passkeyRegisterFinish",
    call: (c) => c.passkeyRegisterFinish(CEREMONY, credential),
    credential: true,
  },
  authPasskeyRename: { method: "renamePasskey", call: (c, b) => c.renamePasskey(7, b) },
  authPasskeyRemove: {
    method: "removePasskey",
    call: (c, b: FactorRemovalRequest) => c.removePasskey(7, ...removalArgs(b)),
  },
  authWebAuthnSignals: { method: "webauthnSignals", call: (c) => c.webauthnSignals() },
  authSessions: { method: "sessions", call: (c) => c.sessions() },
  authSessionRename: { method: "renameSession", call: (c, b) => c.renameSession("7", b) },
  authSessionPresent: { method: "reportPresence", call: (c) => c.reportPresence() },
  authSessionRenew: { method: "renewSession", call: (c) => c.renewSession() },
  authSessionRevoke: { method: "revokeSession", call: (c) => c.revokeSession("7") },
  authSessionsRevokeOthers: {
    method: "revokeOtherSessions",
    call: (c) => c.revokeOtherSessions(),
  },
  authBrowsers: { method: "browsers", call: (c) => c.browsers() },
  authBrowserForget: { method: "forgetBrowser", call: (c) => c.forgetBrowser("7") },
  authBrowsersForgetOthers: {
    method: "forgetOtherBrowsers",
    call: (c) => c.forgetOtherBrowsers(),
  },
  authActivity: { method: "activity", call: (c) => c.activity() },
  authKeys: { method: "keys", call: (c) => c.keys() },
  authKeyCreate: { method: "createKey", call: (c, b) => c.createKey(b) },
  authKeyRename: { method: "renameKey", call: (c, b) => c.renameKey(7, b) },
  authKeyRights: { method: "setKeyRights", call: (c, b) => c.setKeyRights(7, b) },
  authKeyPause: { method: "pauseKey", call: (c) => c.pauseKey(7) },
  authKeyResume: { method: "resumeKey", call: (c) => c.resumeKey(7) },
  authKeyRotate: { method: "rotateKey", call: (c) => c.rotateKey(7) },
  authKeyRevoke: { method: "revokeKey", call: (c) => c.revokeKey(7) },
  authRights: { method: "rights", call: (c) => c.rights() },
  authAdminUsers: { method: "adminUsers", call: (c) => c.adminUsers() },
  authAdminUserCreate: { method: "adminCreateUser", call: (c, b) => c.adminCreateUser(b) },
  authAdminUserUpdate: { method: "adminUpdateUser", call: (c, b) => c.adminUpdateUser(7, b) },
  authAdminTemporaryPassword: {
    method: "adminTemporaryPassword",
    call: (c, b) => c.adminTemporaryPassword(7, b),
  },
  authAdminUserBrowsers: { method: "adminUserBrowsers", call: (c) => c.adminUserBrowsers(7) },
  authAdminUserBrowsersForget: {
    method: "adminForgetBrowsers",
    call: (c, b) => c.adminForgetBrowsers(7, b),
  },
  authAdminUserFactors: { method: "adminUserFactors", call: (c) => c.adminUserFactors(7) },
  authAdminFactorsRemove: {
    method: "adminRemoveFactors",
    call: (c, b) => c.adminRemoveFactors(7, b),
  },
  authAdminOwner: { method: "adminSetOwner", call: (c, b) => c.adminSetOwner(7, b) },
  authAdminOIDCUnlink: { method: "adminUnlinkOIDC", call: (c) => c.adminUnlinkOIDC(7) },
  authAdminSSOReadiness: {
    method: "adminSSOReadiness",
    call: (c) => c.adminSSOReadiness("for_linked"),
    search: "?mode=for_linked",
  },
  authAdminSSOApply: { method: "adminApplySSO", call: (c) => c.adminApplySSO("for_linked") },
  authAdminUsersDelete: { method: "adminDeleteUsers", call: (c, b) => c.adminDeleteUsers(b) },
  authAdminInvite: { method: "adminInvite", call: (c, b) => c.adminInvite(b) },
  authAdminKeys: { method: "adminKeys", call: (c) => c.adminKeys() },
  authAdminKeyRevoke: { method: "adminRevokeKey", call: (c) => c.adminRevokeKey(7) },
  authAdminTokens: { method: "adminTokens", call: (c) => c.adminTokens() },
  authAdminInviteRevoke: {
    method: "adminRevokeInvite",
    call: (c) => c.adminRevokeInvite("7"),
  },
  authAdminInviteSend: { method: "adminSendInvite", call: (c) => c.adminSendInvite("7") },
  authAdminSecurityLog: { method: "adminSecurityLog", call: (c) => c.adminSecurityLog() },
};

export function binding(name: string): Binding {
  if (!Object.hasOwn(bindings, name)) {
    throw new Error(`no client method for route ${name}`);
  }
  const b = bindings[name];
  if (b === undefined) {
    throw new Error(`no client method for route ${name}`);
  }
  return b;
}
