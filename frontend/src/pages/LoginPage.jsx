import React, { useState } from 'react';
import { Lock, Mail, ShieldCheck, UserPlus, LogIn, AlertTriangle, User } from 'lucide-react';
import { api } from '../lib/api';

export default function LoginPage({ onAuthenticated }) {
  const [mode, setMode] = useState('login'); // 'login' | 'register'
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [fullName, setFullName] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [info, setInfo] = useState('');

  async function handleSubmit(e) {
    e.preventDefault();
    setError('');
    setInfo('');
    setLoading(true);
    try {
      if (mode === 'register') {
        await api.register({ email: email.trim(), full_name: fullName.trim(), password });
        setInfo('Account registered successfully. Note: SOC views require an admin or analyst role.');
        setMode('login');
      } else {
        const res = await api.login({ email: email.trim(), password });
        onAuthenticated(res.access_token, res.user);
      }
    } catch (err) {
      setError(err.message || 'Authentication failed.');
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="flex min-h-screen items-center justify-center bg-[#070b14] px-4 py-10">
      <div className="w-full max-w-md">
        <div className="mb-8 text-center">
          <div className="mx-auto mb-4 flex h-14 w-14 items-center justify-center rounded-2xl border border-cyan-500/40 bg-cyan-500/10 shadow-lg shadow-cyan-500/10">
            <ShieldCheck className="h-8 w-8 text-cyan-400" aria-hidden="true" />
          </div>
          <h1 className="text-2xl font-bold tracking-tight text-white">APIShield AI</h1>
          <p className="mt-1 text-sm text-slate-400">
            AI-Powered API Abuse Detection &amp; Prevention SOC
          </p>
        </div>

        <div className="soc-card p-6 sm:p-7">
          <div className="mb-5 grid grid-cols-2 rounded-lg border border-[#1e2a42] bg-[#090f1d] p-1">
            <button
              type="button"
              onClick={() => {
                setMode('login');
                setError('');
              }}
              className={`flex items-center justify-center gap-1.5 rounded-md py-2 text-sm font-medium transition ${
                mode === 'login' ? 'bg-cyan-600 text-white' : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <LogIn className="h-4 w-4" aria-hidden="true" />
              Sign In
            </button>
            <button
              type="button"
              onClick={() => {
                setMode('register');
                setError('');
              }}
              className={`flex items-center justify-center gap-1.5 rounded-md py-2 text-sm font-medium transition ${
                mode === 'register' ? 'bg-cyan-600 text-white' : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <UserPlus className="h-4 w-4" aria-hidden="true" />
              Register
            </button>
          </div>

          {error && (
            <div
              role="alert"
              className="mb-4 flex items-start gap-2 rounded-lg border border-rose-500/40 bg-rose-950/40 p-3 text-xs text-rose-200"
            >
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" aria-hidden="true" />
              <span>{error}</span>
            </div>
          )}

          {info && (
            <div className="mb-4 rounded-lg border border-emerald-500/40 bg-emerald-950/35 p-3 text-xs text-emerald-200">
              {info}
            </div>
          )}

          <form onSubmit={handleSubmit} className="space-y-4">
            {mode === 'register' && (
              <div>
                <label htmlFor="fullName" className="mb-1.5 block text-xs font-medium text-slate-300">
                  Full Name
                </label>
                <div className="relative">
                  <User
                    className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-500"
                    aria-hidden="true"
                  />
                  <input
                    id="fullName"
                    type="text"
                    required
                    minLength={2}
                    value={fullName}
                    onChange={(e) => setFullName(e.target.value)}
                    placeholder="Alex Security"
                    className="soc-input w-full pl-9"
                  />
                </div>
              </div>
            )}

            <div>
              <label htmlFor="email" className="mb-1.5 block text-xs font-medium text-slate-300">
                Email Address
              </label>
              <div className="relative">
                <Mail
                  className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-500"
                  aria-hidden="true"
                />
                <input
                  id="email"
                  type="email"
                  required
                  autoComplete="email"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="admin@apishield.example.com"
                  className="soc-input w-full pl-9"
                />
              </div>
            </div>

            <div>
              <label htmlFor="password" className="mb-1.5 block text-xs font-medium text-slate-300">
                Password
              </label>
              <div className="relative">
                <Lock
                  className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-500"
                  aria-hidden="true"
                />
                <input
                  id="password"
                  type="password"
                  required
                  minLength={mode === 'register' ? 8 : 1}
                  autoComplete={mode === 'login' ? 'current-password' : 'new-password'}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder={mode === 'register' ? 'Min 8 chars with letter & number' : '••••••••'}
                  className="soc-input w-full pl-9"
                />
              </div>
            </div>

            <button type="submit" disabled={loading} className="soc-btn-primary w-full py-2.5">
              {loading
                ? 'Authenticating…'
                : mode === 'login'
                ? 'Sign In to SOC Dashboard'
                : 'Create Account'}
            </button>
          </form>

          <p className="mt-5 text-center text-xs text-slate-500">
            Connected to live FastAPI + PostgreSQL backend (<span className="font-mono">apishield_db</span>).
            Standard accounts see profile &amp; security checks; SOC views require{' '}
            <span className="text-cyan-400">admin</span> or <span className="text-cyan-400">analyst</span> role.
          </p>
        </div>
      </div>
    </div>
  );
}
