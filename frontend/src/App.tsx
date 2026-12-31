import { useCallback, useMemo, useState } from "react";

import { Api } from "./api";
import { Console } from "./Console";
import { SignIn } from "./SignIn";

const STORAGE_KEY = "agentshield.operator-token";

export function App() {
  const [token, setToken] = useState(() => sessionStorage.getItem(STORAGE_KEY));
  const [message, setMessage] = useState<string | null>(null);

  const signIn = useCallback((value: string) => {
    sessionStorage.setItem(STORAGE_KEY, value);
    setMessage(null);
    setToken(value);
  }, []);

  const signOut = useCallback((reason: string | null) => {
    sessionStorage.removeItem(STORAGE_KEY);
    setMessage(reason);
    setToken(null);
  }, []);

  const api = useMemo(
    () =>
      token === null
        ? null
        : new Api(token, () => {
            // A late answer to an earlier sign-in must not end the current one.
            if (sessionStorage.getItem(STORAGE_KEY) === token) {
              signOut("You were signed out because the server no longer accepts your token.");
            }
          }),
    [token, signOut],
  );

  if (api === null) return <SignIn message={message} onSignIn={signIn} />;
  return (
    <Console
      api={api}
      onSignOut={() => {
        signOut(null);
      }}
    />
  );
}
