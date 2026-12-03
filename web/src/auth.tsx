import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from "react";
import { api } from "./api/client";
import * as ep from "./api/endpoints";
import type { Me } from "./api/types";

interface Auth {
  me: Me | null;
  /** Set when the session ended without the user asking. */
  notice: string | null;
  /** Resolves with an MFA challenge token when a second step is needed, else null. */
  signIn: (email: string, password: string) => Promise<string | null>;
  completeMfa: (challenge: string, code: string) => Promise<void>;
  signOut: () => Promise<void>;
  refreshMe: () => Promise<void>;
}

const AuthContext = createContext<Auth | null>(null);

export function AuthProvider({ children, initialMe = null }: { children: ReactNode; initialMe?: Me | null }) {
  const [me, setMe] = useState<Me | null>(initialMe);
  const [notice, setNotice] = useState<string | null>(null);

  useEffect(
    () =>
      api.onSessionLost(() => {
        setMe(null);
        setNotice("Your session has ended. Please sign in again.");
      }),
    [],
  );

  const loadMe = useCallback(async () => {
    try {
      setMe(await ep.getMe());
      setNotice(null);
    } catch (error) {
      api.endSession(false);
      throw error;
    }
  }, []);

  const signIn = useCallback(
    async (email: string, password: string) => {
      const r = await ep.login(email, password);
      if (r.mfaChallenge !== null) return r.mfaChallenge;
      await loadMe();
      return null;
    },
    [loadMe],
  );

  const completeMfa = useCallback(
    async (challenge: string, code: string) => {
      await ep.verifyMfa(challenge, code);
      await loadMe();
    },
    [loadMe],
  );

  const signOut = useCallback(async () => {
    setMe(null);
    setNotice(null);
    await ep.logout();
  }, []);

  const refreshMe = useCallback(async () => {
    setMe(await ep.getMe());
  }, []);

  const value = useMemo(
    () => ({ me, notice, signIn, completeMfa, signOut, refreshMe }),
    [me, notice, signIn, completeMfa, signOut, refreshMe],
  );
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): Auth {
  const value = useContext(AuthContext);
  if (!value) throw new Error("useAuth outside AuthProvider");
  return value;
}
