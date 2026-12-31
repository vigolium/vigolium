import { useState, useCallback } from "react";
import { Upload, FileText } from "lucide-react";
import type { ExportData } from "../types";
import { parseExport } from "../utils/parse";

interface Props {
  onDataLoad: (data: ExportData) => void;
}

export default function FileDropZone({ onDataLoad }: Props) {
  const [isDragging, setIsDragging] = useState(false);
  const [error, setError] = useState<string | null>(null);
  // Re-keys the drop zone so a second bad file shakes it again.
  const [misses, setMisses] = useState(0);

  const parseFile = useCallback(
    (file: File) => {
      setError(null);
      const reader = new FileReader();
      reader.onload = (e) => {
        try {
          const text = e.target?.result as string;
          const lines = text.trim().split("\n");
          const data = parseExport(lines);
          const total = data.scans.length + data.httpRecords.length + data.findings.length + data.modules.length;
          if (total === 0) throw new Error("No valid records found in file");
          onDataLoad(data);
        } catch (err) {
          const message = `Failed to parse: ${err instanceof Error ? err.message : "Unknown error"}`;
          setError(message);
          setMisses((n) => n + 1);
        }
      };
      reader.readAsText(file);
    },
    [onDataLoad]
  );

  const onDrop = useCallback(
    (e: React.DragEvent) => {
      e.preventDefault();
      setIsDragging(false);
      const file = e.dataTransfer.files[0];
      if (file) parseFile(file);
    },
    [parseFile]
  );

  const onFileInput = useCallback(
    (e: React.ChangeEvent<HTMLInputElement>) => {
      const file = e.target.files?.[0];
      if (file) parseFile(file);
    },
    [parseFile]
  );

  return (
    <div className="max-w-lg mx-auto py-24 px-6">
      <div
        key={misses}
        onDragOver={(e) => { e.preventDefault(); setIsDragging(true); }}
        onDragLeave={() => setIsDragging(false)}
        onDrop={onDrop}
        className={`border-2 border-dashed rounded-lg p-14 text-center transition-all cursor-pointer ${
          isDragging ? "border-terracotta bg-terracotta/5" : error ? "v-field-error v-shake" : "border-warm-border"
        }`}
        onClick={() => document.getElementById("file-input")?.click()}
      >
        <div className="flex justify-center mb-4">
          <span className="v-icon-swap w-9 h-9 text-text-muted" data-swapped={isDragging || undefined}>
            <Upload />
            <span className="v-icon-swap-next"><FileText className="w-full h-full text-terracotta" /></span>
          </span>
        </div>
        <p className="font-serif text-xl font-bold text-charcoal mb-2">
          {isDragging ? "Drop your file" : "No Data Available"}
        </p>
        <p className="text-sm text-text-muted font-sans">
          Drop a Vigolium export (.jsonl) here, or click to browse
        </p>
        <p className="text-xs text-text-muted font-sans mt-2">
          Use <code className="bg-cream-dark px-1.5 py-0.5 rounded text-charcoal-light">vigolium export -o report.jsonl</code> to generate
        </p>
        {error && (
          <p role="alert" className="v-swap-in mt-3 text-sm text-rose font-sans">{error}</p>
        )}
        <input
          id="file-input"
          type="file"
          accept=".jsonl,.json"
          onChange={onFileInput}
          className="hidden"
        />
      </div>
    </div>
  );
}
