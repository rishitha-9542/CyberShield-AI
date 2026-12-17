import React, { createContext, useCallback, useContext, useEffect, useState } from "react";
import {
  fetchCurrentUser,
  loginAccount,
  logoutAccount,
  refreshAuthSession,
  setAuthTokenHeader,
  submitMfaChallenge,
} from "../api/auth";
import type { AuthUser, LoginResponseData } from "../types/auth";

interface AuthContextValue {
  user: AuthUser | null;
  accessToken: string | null;
  isAuthenticated: boolean;
  isLoading: boolean;
  login: (email: string, password: string) => Promise<LoginResponseData>;
  completeMfa: (mfaToken: string, code: string, isRecovery?: boolean) => Promise<void>;
  logout: () => Promise<void>;
  refreshProfile: () => Promise<void>;
  hasPermission: (perm: string) => boolean;
}

const AuthContext = createContext<AuthContextValue | undefined>(undefined);

const ACCESS_KEY = "cs_access_token";
const REFRESH_KEY = "cs_refresh_token";

export const AuthProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [user, setUser] = useState<AuthUser | null>(null);
  const [accessToken, setAccessToken] = useState<string | null>(() =>
    sessionStorage.getItem(ACCESS_KEY)
  );
  const [isLoading, setIsLoading] = useState<boolean>(true);

  const applySession = useCallback((data: LoginResponseData) => {
    if (data.access_token && data.refresh_token && data.user) {
      sessionStorage.setItem(ACCESS_KEY, data.access_token);
      sessionStorage.setItem(REFRESH_KEY, data.refresh_token);
      setAuthTokenHeader(data.access_token);
      setAccessToken(data.access_token);
      setUser(data.user);
    }
  }, []);

  const clearSession = useCallback(() => {
    sessionStorage.removeItem(ACCESS_KEY);
    sessionStorage.removeItem(REFRESH_KEY);
    setAuthTokenHeader(null);
    setAccessToken(null);
    setUser(null);
  }, []);

  const refreshProfile = useCallback(async () => {
    const token = sessionStorage.getItem(ACCESS_KEY);
    if (!token) {
      setIsLoading(false);
      return;
    }
    setAuthTokenHeader(token);
    try {
      const res = await fetchCurrentUser();
      if (res.success && res.data) {
        setUser(res.data.user);
      } else {
        clearSession();
      }
    } catch {
      const refreshToken = sessionStorage.getItem(REFRESH_KEY);
      if (refreshToken) {
        try {
          const refreshed = await refreshAuthSession(refreshToken);
          if (refreshed.success && refreshed.data) {
            applySession(refreshed.data);
            return;
          }
        } catch {
          clearSession();
        }
      }
      clearSession();
    } finally {
      setIsLoading(false);
    }
  }, [applySession, clearSession]);

  useEffect(() => {
    refreshProfile();
  }, [refreshProfile]);

  const login = async (email: string, password: string): Promise<LoginResponseData> => {
    const res = await loginAccount({ email, password });
    if (!res.success || !res.data) {
      throw new Error(res.error?.message || "Authentication failed");
    }
    if (!res.data.mfa_required) {
      applySession(res.data);
    }
    return res.data;
  };

  const completeMfa = async (
    mfaToken: string,
    code: string,
    isRecovery = false
  ): Promise<void> => {
    const payload = isRecovery
      ? { mfa_token: mfaToken, recovery_code: code }
      : { mfa_token: mfaToken, totp_code: code };
    const res = await submitMfaChallenge(payload);
    if (!res.success || !res.data) {
      throw new Error(res.error?.message || "MFA verification failed");
    }
    applySession(res.data);
  };

  const logout = async (): Promise<void> => {
    const refreshToken = sessionStorage.getItem(REFRESH_KEY);
    try {
      if (accessToken) {
        await logoutAccount(refreshToken);
      }
    } finally {
      clearSession();
    }
  };

  const hasPermission = useCallback(
    (perm: string) => Boolean(user?.permissions.includes(perm)),
    [user]
  );

  return (
    <AuthContext.Provider
      value={{
        user,
        accessToken,
        isAuthenticated: Boolean(user && accessToken),
        isLoading,
        login,
        completeMfa,
        logout,
        refreshProfile,
        hasPermission,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
};

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error("useAuth must be used within an AuthProvider");
  }
  return ctx;
}
