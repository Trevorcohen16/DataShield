"use client";

import { useState, type FormEvent } from "react";
import { authClient } from "@/lib/auth-client";

export default function SignInPage() {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [pending, setPending] = useState(false);

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError("");
    setPending(true);

    try {
      const result = await authClient.signIn.email({
        email: email.trim(),
        password,
        callbackURL: "/",
      });
      if (result.error) {
        setError("Sign-in failed. Check your details or contact your workspace owner.");
        return;
      }
      window.location.assign("/");
    } catch {
      setError("We could not sign you in. Please try again.");
    } finally {
      setPending(false);
    }
  }

  return (
    <main className="auth-page">
      <section className="auth-card" aria-labelledby="sign-in-title">
        <a className="brand auth-brand" href="/" aria-label="DataShield home">
          <span className="brand-mark">D</span>
          <span>DataShield<small>PRIVACY PLATFORM</small></span>
        </a>
        <div className="auth-heading">
          <div className="eyebrow">SECURE WORKSPACE ACCESS</div>
          <h1 id="sign-in-title">Welcome back</h1>
          <p>Sign in to manage your DataShield workspace.</p>
        </div>
        <form className="auth-form" onSubmit={handleSubmit}>
          <label htmlFor="email">Work email</label>
          <input id="email" type="email" autoComplete="username" required value={email} onChange={(event) => setEmail(event.target.value)} />
          <label htmlFor="password">Password</label>
          <input id="password" type="password" autoComplete="current-password" required value={password} onChange={(event) => setPassword(event.target.value)} />
          {error && <p className="auth-error" role="alert">{error}</p>}
          <button className="primary-button auth-submit" type="submit" disabled={pending}>
            {pending ? "Signing in…" : "Sign in"}
          </button>
        </form>
        <p className="auth-footnote">Access is invitation-only. Contact your workspace owner if you need an account.</p>
      </section>
    </main>
  );
}
