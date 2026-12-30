import axios from "axios";
import { useEffect, useState } from "react";
import useSWR from "swr";
import { baseUrl } from "@/api/baseUrl";
import { sanitizeLogoutUrl } from "@/api/auth-redirect";
import { AuthContext, AuthState } from "./auth-context";

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [auth, setAuth] = useState<AuthState>({
    user: null,
    allowedCameras: [],
    fullCameraAccess: false,
    isLoading: true,
    isAuthenticated: false,
  });

  const { data: profile, error } = useSWR("/profile", {
    revalidateOnFocus: false,
    revalidateOnReconnect: true,
    fetcher: (url) =>
      axios.get(url, { withCredentials: true }).then((res) => res.data),
  });

  useEffect(() => {
    if (error) {
      if (axios.isAxiosError(error) && error.response?.status === 401) {
        // auth required but not logged in
        setAuth({
          user: null,
          allowedCameras: [],
          fullCameraAccess: false,
          isLoading: false,
          isAuthenticated: true,
        });
      }
      return;
    }

    if (profile) {
      if (profile.username && profile.username !== "anonymous") {
        const newUser = {
          username: profile.username,
          role: profile.role || "viewer",
        };

        const allowedCameras = Array.isArray(profile.allowed_cameras)
          ? profile.allowed_cameras
          : [];
        setAuth({
          user: newUser,
          allowedCameras,
          fullCameraAccess: profile.full_camera_access === true,
          isLoading: false,
          isAuthenticated: true,
        });
      } else {
        // Unauthenticated mode (anonymous)
        setAuth({
          user: null,
          allowedCameras: [],
          fullCameraAccess: profile.full_camera_access === true,
          isLoading: false,
          isAuthenticated: false,
        });
      }
    }
  }, [profile, error]);

  const login = (user: AuthState["user"]) => {
    setAuth((current) => ({
      ...current,
      user,
      isLoading: false,
      isAuthenticated: true,
    }));
  };

  const logout = async (customLogoutUrl?: string) => {
    let redirectTarget = `${baseUrl}login`;
    try {
      const response = await axios.post(
        "logout",
        {},
        {
          withCredentials: true,
          headers: { "X-CSRF-TOKEN": 1 },
        },
      );
      const serverRedirect = sanitizeLogoutUrl(response.data?.redirect);
      if (serverRedirect) {
        redirectTarget = serverRedirect;
      }
    } catch {
      // Clear local auth state and navigate even if the request fails
    }

    setAuth({
      user: null,
      allowedCameras: [],
      fullCameraAccess: false,
      isLoading: false,
      isAuthenticated: true,
    });

    const safeCustomUrl = sanitizeLogoutUrl(customLogoutUrl);
    window.location.href = safeCustomUrl ?? redirectTarget;
  };

  return <AuthContext value={{ auth, login, logout }}>{children}</AuthContext>;
}
