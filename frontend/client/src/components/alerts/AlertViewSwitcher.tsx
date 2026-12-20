import { useRef, type ReactNode } from "react";

type ViewMode = "detailed" | "by-ip" | "by-protocol" | "by-severity" | "by-type";

interface ViewOption {
  id: ViewMode;
  label: string;
  icon?: ReactNode;
}

const VIEW_OPTIONS: ViewOption[] = [
  { id: "detailed", label: "Détaillée" },
  { id: "by-ip", label: "Par IP" },
  { id: "by-protocol", label: "Par protocole" },
  { id: "by-severity", label: "Par sévérité" },
  { id: "by-type", label: "Par type" },
];

interface AlertViewSwitcherProps {
  /** Mode actuel */
  value: ViewMode;
  /** Callback de changement */
  onChange: (mode: ViewMode) => void;
  /** Désactiver le composant */
  disabled?: boolean;
}

export function AlertViewSwitcher({
  value,
  onChange,
  disabled = false,
}: AlertViewSwitcherProps) {
  const buttonsRef = useRef<Array<HTMLButtonElement | null>>([]);

  const selectAt = (index: number) => {
    const normalized = (index + VIEW_OPTIONS.length) % VIEW_OPTIONS.length;
    const option = VIEW_OPTIONS[normalized];
    if (!option || disabled) return;
    onChange(option.id);
    buttonsRef.current[normalized]?.focus();
  };

  return (
    <div
      role="tablist"
      aria-label="Mode d'affichage des alertes"
      className="flex flex-wrap items-center gap-1 rounded-md border border-border bg-background p-0.5"
    >
      {VIEW_OPTIONS.map((option, index) => (
        <button
          key={option.id}
          ref={(element) => {
            buttonsRef.current[index] = element;
          }}
          type="button"
          role="tab"
          aria-selected={value === option.id}
          tabIndex={value === option.id ? 0 : -1}
          onClick={() => !disabled && onChange(option.id)}
          onKeyDown={(event) => {
            if (event.key === "ArrowRight") {
              event.preventDefault();
              selectAt(index + 1);
            } else if (event.key === "ArrowLeft") {
              event.preventDefault();
              selectAt(index - 1);
            } else if (event.key === "Home") {
              event.preventDefault();
              selectAt(0);
            } else if (event.key === "End") {
              event.preventDefault();
              selectAt(VIEW_OPTIONS.length - 1);
            } else if (event.key === "Enter" || event.key === " ") {
              event.preventDefault();
              selectAt(index);
            }
          }}
          disabled={disabled}
          className={`rounded-sm px-2 py-1 text-[11px] font-semibold transition-colors focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-foreground ${
            value === option.id
              ? "bg-foreground text-background"
              : "text-muted-foreground hover:text-foreground"
          } ${disabled ? "cursor-not-allowed opacity-50" : ""}`}
        >
          {option.label}
        </button>
      ))}
    </div>
  );
}
