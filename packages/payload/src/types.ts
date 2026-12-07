import type { TokenVerifierOptions, VerifiedIdentity } from '@xignet/core';
import type {
  CollectionSlug,
  Payload,
  PayloadRequest,
  Plugin,
  TypedUser,
} from 'payload';

export type UserResolution<TUser extends TypedUser = TypedUser> =
  | { readonly status: 'allowed'; readonly user: TUser }
  | {
      readonly status: 'denied';
      readonly reason: 'unbound' | 'disabled' | 'not_allowed';
    };

export type ResolveUser<TUser extends TypedUser = TypedUser> = (input: {
  identity: VerifiedIdentity;
  channel: 'login' | 'mcp' | 'session' | 'rest';
  payload: Payload;
  login?: { idTokenClaims: Readonly<Record<string, unknown>> };
}) => Promise<UserResolution<TUser>>;

export type MCPOperation = 'find' | 'create' | 'update';
export interface OperationPolicy {
  readonly scopes: readonly string[];
}

export interface MutationInput {
  readonly operation: 'create' | 'update';
  readonly data: Record<string, unknown>;
  readonly originalDoc?: Record<string, unknown>;
  readonly req: PayloadRequest;
  readonly identity: VerifiedIdentity;
}

/** Return additional required scopes, or false to refuse the mutation. */
export type MutationPolicy = (
  input: MutationInput,
) => readonly string[] | false | Promise<readonly string[] | false>;

export interface EntityPolicy {
  readonly find?: OperationPolicy;
  readonly create?: OperationPolicy;
  readonly update?: OperationPolicy;
  readonly mutationPolicy?: MutationPolicy;
}

export interface XignetPayloadOptions<
  TUser extends TypedUser = TypedUser,
> extends Omit<TokenVerifierOptions, 'audience'> {
  /** Transitional opt-in. Disable after all API-key consumers have migrated. */
  readonly legacyAPIKeys?: boolean;
  readonly rest?: import('./rest.js').RestOptions;
  readonly resource: string;
  readonly admissionScopes: readonly string[];
  readonly userCollection: CollectionSlug;
  readonly resolveUser: ResolveUser<TUser>;
  /** xignet-only disables passwords; API keys require the explicit legacyAPIKeys bridge. */
  readonly sessionAuthentication?: 'mixed' | 'xignet-only';
  readonly login?: {
    readonly enabled: boolean;
    readonly clientId: string;
    readonly redirectUri: string;
    readonly scopes: readonly string[];
    readonly transactionSecret: string;
    readonly successRedirect: string;
    readonly session: {
      readonly maxAgeSeconds: number;
      readonly absoluteMaxAgeSeconds: number;
    };
  };
  readonly mcp: {
    readonly enabled: boolean;
    /** Disable mutation capabilities without changing configured schemas. Defaults to true. */
    readonly writesEnabled?: boolean;
    readonly collections: Readonly<Record<string, EntityPolicy>>;
    readonly globals?: Readonly<Record<string, Omit<EntityPolicy, 'create'>>>;
    /** Include scopes returned dynamically by mutationPolicy. */
    readonly scopesSupported?: readonly string[];
  };
}

export interface XignetPayloadIntegration {
  readonly loginEnabled: boolean;
  /**
   * Wrap every Payload REST method to reject Bearer failures before dispatch.
   * `dispatch.path` is the pathname Payload will route (the `path` given to
   * `handleEndpoints`); the adapter authorizes it and passes it back to `next`.
   */
  rest(
    request: Request,
    payload: Payload,
    dispatch: { readonly path: string },
    next: (path: string) => Promise<Response>,
  ): Promise<Response>;
  plugin(): Plugin;
  /** HTTP metadata response; mount at the resource's well-known path. */
  metadata(): Response;
  login(request: Request): Promise<Response>;
  callback(request: Request, payload: Payload): Promise<Response>;
  revokeUserSessions(input: {
    payload: Payload;
    userId: string | number;
    req?: PayloadRequest;
  }): Promise<void>;
}
