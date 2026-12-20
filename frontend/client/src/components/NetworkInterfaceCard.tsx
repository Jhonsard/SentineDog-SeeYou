import {useState, useEffect, useRef} from 'react';
import { Panel } from '@/components/dashboard/Panel';
import { Button } from '@/components/ui/button';
import { toast } from 'sonner';
import Config from '@/config';
import { useAuth } from '@/contexts/AuthContext';

interface IfaceInfo {
  name: string;
  operstate?: string;
  mac?: string | null;
  ipv4?: string | null;
}

interface NetworkInterfaceCardProps {
  liveIface?: string;
}

export default function NetworkInterfaceCard({ liveIface }: NetworkInterfaceCardProps) {
  const { role } = useAuth();
  const notify = { error: (m: string) => toast.error(m), success: (m: string) => toast.success(m), info: (m: string) => toast.info(m) };
  const [interfaces, setInterfaces] = useState<IfaceInfo[]>([]);
  const [current, setCurrent] = useState<string | null>(null);
  const [selected, setSelected] = useState<string>('');
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState<boolean>(false);
  const abortRef = useRef<AbortController | null>(null);

  useEffect(() => {
    const controller = new AbortController();
    abortRef.current = controller;

    const load = async () => {
      setLoading(true);
      setError(null);
      try {
        const res = await fetch(Config.ENDPOINTS.INTERFACE.LIST, {
          method: 'GET',
          headers: { 'Authorization': `Bearer ${localStorage.getItem('token') || ''}` },
          signal: controller.signal,
        });
        if (!res.ok) {
          throw new Error(
            `Interface : impossible de charger (${res.status}).`,
          );
        }
        const data = await res.json();
        setInterfaces(data.interfaces ?? []);
        setCurrent(data.current ?? null);
        setSelected(data.current ?? '');
      } catch (e: any) {
        if (e.name !== 'AbortError') {
          if (String(e?.message ?? '').includes('401')) {
            notify.error('Session expirée. Rechargez la page.');
          } else {
            setError('Impossible de charger les interfaces.');
          }
        }
      } finally {
        setLoading(false);
      }
    };

    load();
    return () => {
      controller.abort();
    };
  }, [toast]);

  const isAdmin = role === 'admin';
  const canEdit = isAdmin && current !== null;
  const selectedIface = interfaces.find(iface => iface.name === selected);

  const handleSave = async () => {
    if (!canEdit || !selected || selected === current) {
      return;
    }

    setSaving(true);
    try {
      const res = await fetch(Config.ENDPOINTS.INTERFACE.SELECT, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Authorization': `Bearer ${localStorage.getItem('token') || ''}`,
        },
        body: JSON.stringify({ name: selected }),
      });
      const data = await res.json();
      if (!res.ok) {
        setError(data.detail ?? 'Échec de la sélection.');
        notify.error(data.detail ?? 'Échec de la sélection.');
        return;
      }
      notify.success(data.new ? `Interface changée : ${data.new}` : 'Interface sélectionnée.');
      setCurrent(data.new ?? selected);
    } catch (e: any) {
      notify.error('Impossible d appliquer la sélection.');
      setError('Erreur de réseau.');
    } finally {
      setSaving(false);
    }
  };

  const statusLabel = (info: IfaceInfo) => {
    const state = info.operstate ? info.operstate.toLowerCase() : '';
    if (state === 'up' || state === 'active') return 'Actif';
    if (state === 'down') return 'Inactif';
    return state || 'Inconnu';
  };

  const displayValue = (info: IfaceInfo) => {
    const parts: string[] = [];
    if (info.ipv4) parts.push(info.ipv4);
    else parts.push('Aucune IPv4');
    if (info.mac) parts.push(`MAC ${info.mac}`);
    return parts.join(' — ');
  };

  return (
    <Panel title="Interface réseau" compact>
      {loading && (
        <div className="flex items-center justify-center py-6 text-muted-foreground">
          <span className="loading" /> Chargement des interfaces…
        </div>
      )}
      {error && !loading && (
        <div className="flex items-center gap-2 text-destructive">
          <svg className="w-5 h-5" fill="none" viewBox="0 0 24 24" stroke="currentColor">
            <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M12 9v2m0 4h.01m-6.938 4h13.856c1.54 0 2.572-1.662 2.572-2.572V7.572c0-1.539-1.032-2.572-2.572-2.572H3.063c-1.54 0-2.572 1.032-2.572 2.572v1.664M12 9v10" />
          </svg>
          {error}
        </div>
      )}

      {!loading && !error && interfaces.length === 0 && (
        <div className="flex items-center gap-2 text-muted-foreground py-4">
          <svg className="w-5 h-5" fill="none" viewBox="0 0 24 24" stroke="currentColor">
            <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M21 21l-6-6m2-5a7 7 0 11-14 0 7 7 0 0114 0z" />
          </svg>
          Aucune interface détectée.
        </div>
      )}

      {!loading && interfaces.length > 0 && (
        <>
          <div className="mb-4 flex items-center justify-between text-sm text-muted-foreground">
            <span>Interface actuellement utilisée : {current ?? '—'}</span>
            <Button variant="ghost" size="sm" onClick={() => {
              const controller = new AbortController();
              abortRef.current?.abort();
              abortRef.current = controller;
              setLoading(true);
              setError(null);
              // simple re-fetch
              fetch(Config.ENDPOINTS.INTERFACE.LIST, {
                method: 'GET',
                headers: { 'Authorization': `Bearer ${localStorage.getItem('token') || ''}` },
                signal: controller.signal,
              }).then(r => r.json()).then(d => {
                setInterfaces(d.interfaces ?? []);
                setCurrent(d.current ?? null);
                setSelected(d.current ?? '');
              }).catch(() => setError('Rechargement impossible.'));
            }}>
              Actualiser
            </Button>
          </div>

          <div className="space-y-2">
            <label className="text-sm w-full">Choisir l'interface :</label>
            <select
              className="w-full rounded-md border bg-background px-3 py-2 text-sm"
              value={selected}
              onChange={e => setSelected(e.target.value)}
              disabled={!canEdit || saving}
            >
              {interfaces.map(iface => (
                <option key={iface.name} value={iface.name} disabled={!canEdit && iface.name !== current}>
                  {iface.name} — {statusLabel(iface)} — {displayValue(iface)}
                </option>
              ))}
            </select>

            {canEdit && selectedIface && selectedIface.name !== current && (
              <div className="flex justify-end gap-2 pt-2">
                <Button variant="ghost" size="sm" onClick={() => setError(null)}>Annuler</Button>
                <Button disabled={saving} onClick={handleSave}>
                  {saving ? 'Application…' : 'Appliquer'}
                </Button>
              </div>
            )}
          </div>

          {current && current !== selected && !saving && (
            <p className="mt-4 text-sm text-warning">
              L interface affichée ({current}) est différente de la sélection ({selected}). Appliquer pour synchroniser.
            </p>
          )}
        </>
      )}

      {!canEdit && interfaces.length > 0 && (
        <div className="pt-2 text-sm text-muted-foreground">
          Lecture seule : seuls les administrateurs peuvent modifier l interface.
          Interface active : {current ?? '—'}
        </div>
      )}
    </Panel>
  );
}
