import { useState } from "react";
import { Loader2, X } from "lucide-react";
import type { TargetCreatePayload } from "../types";

interface AddTargetModalProps {
  open: boolean;
  onClose: () => void;
  onCreate: (payload: TargetCreatePayload) => Promise<void>;
}

const DEFAULT_PORT_RANGE = "1-1024,2222,8000-8080";

export function AddTargetModal({ open, onClose, onCreate }: AddTargetModalProps) {
  const [name, setName] = useState("");
  const [host, setHost] = useState("");
  const [portRange, setPortRange] = useState(DEFAULT_PORT_RANGE);
  const [tlsPort, setTlsPort] = useState("");
  const [enabled, setEnabled] = useState(true);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  if (!open) return null;

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      const parsedTls = tlsPort.trim() === "" ? null : Number(tlsPort.trim());
      if (parsedTls !== null && (!Number.isInteger(parsedTls) || parsedTls < 1 || parsedTls > 65535)) {
        throw new Error("TLS check port must be a valid port between 1 and 65535.");
      }

      await onCreate({
        name: name.trim(),
        host: host.trim(),
        port_range: portRange.trim() || DEFAULT_PORT_RANGE,
        enabled,
        tls_check_port: parsedTls,
      });

      setName("");
      setHost("");
      setPortRange(DEFAULT_PORT_RANGE);
      setTlsPort("");
      setEnabled(true);
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to create target");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 backdrop-blur-sm">
      <div className="w-full max-w-md rounded-xl border border-slate-800 bg-slate-900 p-6 shadow-2xl">
        <div className="flex items-center justify-between border-b border-slate-800 pb-3">
          <h2 className="text-base font-semibold text-slate-100">Add Authorized Target</h2>
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg p-1 text-slate-400 hover:bg-slate-800 hover:text-slate-100"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="mt-4 space-y-4">
          {error && (
            <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-200">
              {error}
            </div>
          )}

          <div>
            <label className="block text-xs font-medium text-slate-300">Target Name</label>
            <input
              type="text"
              required
              placeholder="e.g. lab-api"
              value={name}
              onChange={(e) => setName(e.target.value)}
              className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
            />
          </div>

          <div>
            <label className="block text-xs font-medium text-slate-300">Host (IP or Hostname)</label>
            <input
              type="text"
              required
              placeholder="e.g. lab-web or 172.20.0.5"
              value={host}
              onChange={(e) => setHost(e.target.value)}
              className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-sm text-slate-100 placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
            />
          </div>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div>
              <label className="block text-xs font-medium text-slate-300">Port Range</label>
              <input
                type="text"
                required
                value={portRange}
                onChange={(e) => setPortRange(e.target.value)}
                className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-300">
                TLS Check Port (optional)
              </label>
              <input
                type="number"
                min={1}
                max={65535}
                placeholder="443"
                value={tlsPort}
                onChange={(e) => setTlsPort(e.target.value)}
                className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
              />
            </div>
          </div>

          <label className="flex items-center gap-2 text-xs text-slate-300">
            <input
              type="checkbox"
              checked={enabled}
              onChange={(e) => setEnabled(e.target.checked)}
              className="h-4 w-4 rounded border-slate-700 bg-slate-950 text-cyan-500 focus:ring-cyan-500"
            />
            Include in scheduled background scans
          </label>

          <p className="rounded-lg border border-amber-500/20 bg-amber-500/5 px-3 py-2 text-[11px] text-amber-200/80">
            Only add hosts you own or have explicit authorization to scan.
          </p>

          <div className="flex items-center justify-end gap-2 pt-2">
            <button
              type="button"
              onClick={onClose}
              className="rounded-lg border border-slate-700 px-4 py-2 text-xs font-medium text-slate-300 hover:bg-slate-800"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={submitting}
              className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-500 px-4 py-2 text-xs font-semibold text-slate-950 transition hover:bg-cyan-400 disabled:opacity-50"
            >
              {submitting && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
              Create Target
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
