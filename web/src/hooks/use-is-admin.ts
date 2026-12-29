import { useContext } from "react";
import { AuthContext } from "@/context/auth-context";

export function useIsAdmin() {
  const { auth } = useContext(AuthContext);
  const isAdmin =
    (!auth.isLoading && !auth.isAuthenticated) ||
    (auth.isAuthenticated && auth.user?.role === "admin");
  return isAdmin;
}
