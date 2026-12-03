import { createContext, useContext, useEffect, useState, type ReactNode } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { api, type ResponseOf } from "./api";

type Me = ResponseOf<"/auth/me", "get">;
type User = Me["user"];

interface AuthState {
	user: User | null;
	loading: boolean;
	login: (email: string, password: string) => Promise<void>;
	logout: () => Promise<void>;
}

const AuthContext = createContext<AuthState | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
	const qc = useQueryClient();
	const [loading, setLoading] = useState(true);
	const { data, isLoading } = useQuery({
		queryKey: ["me"],
		queryFn: () => api.get<Me>("/auth/me"),
		retry: 0,
		staleTime: 30000,
	});
	useEffect(() => setLoading(isLoading), [isLoading]);
	const value: AuthState = {
		user: data?.user ?? null,
		loading,
		login: async (email, password) => {
			await api.post("/auth/login", { email, password });
			await qc.invalidateQueries({ queryKey: ["me"] });
		},
		logout: async () => {
			await api.post("/auth/logout");
			qc.clear();
		},
	};
	return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth() {
	const ctx = useContext(AuthContext);
	if (!ctx) throw new Error("useAuth outside AuthProvider");
	return ctx;
}
