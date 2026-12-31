import { useEffect, useRef, useState, type SyntheticEvent } from "react";

import { Api, describeError, HttpError } from "./api";
import { WarningIcon } from "./icons";

interface Props {
  message: string | null;
  onSignIn: (token: string) => void;
}

export function SignIn({ message, onSignIn }: Props) {
  const [token, setToken] = useState("");
  const [problem, setProblem] = useState(message);
  const [checking, setChecking] = useState(false);
  const field = useRef<HTMLInputElement>(null);

  useEffect(() => {
    document.title = "Sign in - AgentShield";
    field.current?.focus();
  }, []);

  const submit = async (event: SyntheticEvent): Promise<void> => {
    event.preventDefault();
    if (checking) return;
    const value = token.trim();
    const rejection = "That token was not accepted. Use the operator token, not the gateway token.";
    if (value === "") {
      setProblem("Enter the operator token.");
      field.current?.focus();
      return;
    }
    // Anything else cannot be sent in an HTTP header.
    if (!/^[\x21-\x7e]+$/.test(value)) {
      setProblem(rejection);
      field.current?.focus();
      return;
    }
    setChecking(true);
    setProblem(null);
    try {
      await new Api(value).checkSession();
      onSignIn(value);
    } catch (error) {
      const rejected = error instanceof HttpError && error.status === 401;
      setProblem(rejected ? rejection : `${describeError(error)} Try again.`);
      setChecking(false);
      field.current?.focus();
    }
  };

  return (
    <main className="sign-in">
      <h1>AgentShield</h1>
      <p>Sign in to approve or deny what your AI agents are asking to do.</p>
      <form onSubmit={(event) => void submit(event)} noValidate>
        <label htmlFor="token">Operator token</label>
        <input
          id="token"
          ref={field}
          type="password"
          autoComplete="off"
          spellCheck={false}
          value={token}
          onChange={(event) => {
            setToken(event.target.value);
          }}
          aria-invalid={problem !== null}
          aria-describedby="token-help token-problem"
        />
        <p id="token-help" className="muted">
          Kept in this browser tab until you sign out or close it.
        </p>
        <p id="token-problem" className="problem" role="alert">
          {problem !== null && (
            <>
              <WarningIcon />
              <span>{problem}</span>
            </>
          )}
        </p>
        <button type="submit" className="primary" disabled={checking}>
          {checking ? "Checking" : "Sign in"}
        </button>
      </form>
    </main>
  );
}
