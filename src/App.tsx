/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  Copy,
  Cpu,
  Download,
  Eye,
  EyeOff,
  FileCode2,
  FileKey2,
  FileLock2,
  FileText,
  KeyRound,
  Lock,
  RefreshCw,
  Shield,
  ShieldCheck,
  Unlock,
  Upload,
  X,
} from 'lucide-react';

type VaultMode = 'encrypt' | 'decrypt';

interface CryptoTelemetry {
  saltHex: string;
  ivHex: string;
  originalName: string;
  filenameByteLength: number;
  ciphertextByteLength: number;
  totalOutputBytes: number;
  inputBytes: number;
  durationMs: number;
  source: 'encrypted' | 'decrypted' | 'inspected';
}

interface OperationResult {
  mode: VaultMode;
  outputFilename: string;
  outputBytes: number;
  downloadUrl: string;
  durationMs: number;
}

const PBKDF2_ITERATIONS = 100_000;
const SALT_BYTES = 16;
const IV_BYTES = 12;
const NAME_LENGTH_BYTES = 2;
const GCM_TAG_BYTES = 16;
const MIN_ENC_HEADER_BYTES = SALT_BYTES + IV_BYTES + NAME_LENGTH_BYTES;

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

function formatHexGrouped(hex: string): string {
  return hex.toUpperCase().replace(/(.{4})/g, '$1 ').trim();
}

function formatBytes(bytes: number): string {
  if (bytes === 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  const i = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  const value = bytes / Math.pow(1024, i);
  return `${value >= 100 || i === 0 ? value.toFixed(0) : value.toFixed(2)} ${units[i]}`;
}

function sanitizeFilename(name: string): string {
  const cleaned = name.replace(/[\\/]/g, '_').replace(/\0/g, '').trim();
  return cleaned.length > 0 ? cleaned : 'cozulmus_dosya';
}

function generateStrongPassword(length = 24): string {
  const charset =
    'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*()-_=+';
  const randomValues = new Uint32Array(length);
  window.crypto.getRandomValues(randomValues);
  let result = '';
  for (let i = 0; i < length; i++) {
    result += charset[randomValues[i] % charset.length];
  }
  return result;
}

function evaluatePasswordStrength(password: string): {
  level: 0 | 1 | 2 | 3 | 4;
  label: string;
  barClass: string;
  textClass: string;
} {
  if (!password) {
    return { level: 0, label: '', barClass: 'bg-slate-800', textClass: 'text-slate-500' };
  }
  let score = 0;
  if (password.length >= 8) score += 1;
  if (password.length >= 14) score += 1;
  if (/[a-z]/.test(password) && /[A-Z]/.test(password)) score += 1;
  if (/\d/.test(password)) score += 1;
  if (/[^A-Za-z0-9]/.test(password)) score += 1;

  if (password.length < 6 || score <= 1) {
    return { level: 1, label: 'Zayıf', barClass: 'bg-red-500', textClass: 'text-red-400' };
  }
  if (score === 2) {
    return { level: 2, label: 'Orta', barClass: 'bg-amber-500', textClass: 'text-amber-400' };
  }
  if (score === 3 || score === 4) {
    return { level: 3, label: 'Güçlü', barClass: 'bg-emerald-500', textClass: 'text-emerald-400' };
  }
  return { level: 4, label: 'Çok Güçlü', barClass: 'bg-emerald-400', textClass: 'text-emerald-300' };
}

async function deriveAesKey(
  password: string,
  salt: Uint8Array,
  usage: KeyUsage[]
): Promise<CryptoKey> {
  const encoder = new TextEncoder();
  const keyMaterial = await window.crypto.subtle.importKey(
    'raw',
    encoder.encode(password),
    { name: 'PBKDF2' },
    false,
    ['deriveKey']
  );

  return window.crypto.subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt: salt as BufferSource,
      iterations: PBKDF2_ITERATIONS,
      hash: 'SHA-256',
    },
    keyMaterial,
    {
      name: 'AES-GCM',
      length: 256,
    },
    false,
    usage
  );
}

function triggerBrowserDownload(url: string, filename: string): void {
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  anchor.style.display = 'none';
  document.body.appendChild(anchor);
  anchor.click();
  document.body.removeChild(anchor);
}

export default function App() {
  const [mode, setMode] = useState<VaultMode>('encrypt');
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [isDragging, setIsDragging] = useState(false);
  const [isProcessing, setIsProcessing] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [errorSubtext, setErrorSubtext] = useState<string | null>(null);
  const [telemetry, setTelemetry] = useState<CryptoTelemetry | null>(null);
  const [result, setResult] = useState<OperationResult | null>(null);
  const [copiedField, setCopiedField] = useState<'salt' | 'iv' | 'password' | null>(null);

  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const lastDownloadUrlRef = useRef<string | null>(null);

  const cryptoSupported =
    typeof window !== 'undefined' &&
    typeof window.crypto !== 'undefined' &&
    typeof window.crypto.subtle !== 'undefined';

  useEffect(() => {
    return () => {
      if (lastDownloadUrlRef.current) {
        URL.revokeObjectURL(lastDownloadUrlRef.current);
      }
    };
  }, []);

  const clearPreviousDownloadUrl = useCallback(() => {
    if (lastDownloadUrlRef.current) {
      URL.revokeObjectURL(lastDownloadUrlRef.current);
      lastDownloadUrlRef.current = null;
    }
  }, []);

  const inspectEncryptedFileHeader = useCallback(async (file: File) => {
    try {
      const sliceSize = Math.min(file.size, 4096);
      const buffer = await file.slice(0, sliceSize).arrayBuffer();
      const bytes = new Uint8Array(buffer);

      if (bytes.length < MIN_ENC_HEADER_BYTES + 1 + GCM_TAG_BYTES) {
        setTelemetry(null);
        return;
      }

      const salt = bytes.slice(0, SALT_BYTES);
      const iv = bytes.slice(SALT_BYTES, SALT_BYTES + IV_BYTES);
      const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
      const nameLen = view.getUint16(SALT_BYTES + IV_BYTES, false);

      if (nameLen === 0 || MIN_ENC_HEADER_BYTES + nameLen + GCM_TAG_BYTES > file.size) {
        setTelemetry(null);
        return;
      }

      let originalName = 'Gizli Başlık';
      if (MIN_ENC_HEADER_BYTES + nameLen <= bytes.length) {
        const nameBytes = bytes.slice(MIN_ENC_HEADER_BYTES, MIN_ENC_HEADER_BYTES + nameLen);
        try {
          originalName = sanitizeFilename(new TextDecoder('utf-8', { fatal: true }).decode(nameBytes));
        } catch {
          setTelemetry(null);
          return;
        }
      }

      setTelemetry({
        saltHex: bytesToHex(salt),
        ivHex: bytesToHex(iv),
        originalName,
        filenameByteLength: nameLen,
        ciphertextByteLength: file.size - (MIN_ENC_HEADER_BYTES + nameLen),
        totalOutputBytes: file.size,
        inputBytes: file.size,
        durationMs: 0,
        source: 'inspected',
      });
    } catch {
      setTelemetry(null);
    }
  }, []);

  const handleModeSwitch = (nextMode: VaultMode) => {
    if (nextMode === mode) return;
    setMode(nextMode);
    setSelectedFile(null);
    setPassword('');
    setConfirmPassword('');
    setErrorMessage(null);
    setErrorSubtext(null);
    setResult(null);
    setTelemetry(null);
    clearPreviousDownloadUrl();
    if (fileInputRef.current) {
      fileInputRef.current.value = '';
    }
  };

  const handleFileSelect = useCallback(
    (file: File | null) => {
      setSelectedFile(file);
      setErrorMessage(null);
      setErrorSubtext(null);
      setResult(null);
      clearPreviousDownloadUrl();

      if (!file) {
        setTelemetry(null);
        if (fileInputRef.current) {
          fileInputRef.current.value = '';
        }
        return;
      }

      if (mode === 'decrypt') {
        void inspectEncryptedFileHeader(file);
      } else {
        setTelemetry(null);
      }
    },
    [clearPreviousDownloadUrl, inspectEncryptedFileHeader, mode]
  );

  const handleDrop = (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    e.stopPropagation();
    setIsDragging(false);
    const droppedFile = e.dataTransfer.files?.[0] ?? null;
    if (droppedFile) {
      handleFileSelect(droppedFile);
    }
  };

  const handleDragOver = (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    e.stopPropagation();
    if (!isDragging) setIsDragging(true);
  };

  const handleDragLeave = (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    e.stopPropagation();
    setIsDragging(false);
  };

  const handleCopy = async (value: string, field: 'salt' | 'iv' | 'password') => {
    if (!value) return;
    try {
      await navigator.clipboard.writeText(value);
      setCopiedField(field);
      window.setTimeout(() => {
        setCopiedField((prev) => (prev === field ? null : prev));
      }, 1800);
    } catch {
      // Clipboard API may be unavailable in restricted contexts
    }
  };

  const handleGeneratePassword = () => {
    const generated = generateStrongPassword(24);
    setPassword(generated);
    setConfirmPassword(generated);
    setShowPassword(true);
    setErrorMessage(null);
    setErrorSubtext(null);
  };

  const handleEncrypt = async () => {
    if (!selectedFile) {
      setErrorMessage('Lütfen şifrelenecek bir dosya seçin.');
      setErrorSubtext(null);
      return;
    }
    if (!password) {
      setErrorMessage('Lütfen şifreleme için bir parola girin.');
      setErrorSubtext(null);
      return;
    }
    if (confirmPassword && password !== confirmPassword) {
      setErrorMessage('Girilen parolalar birbiriyle eşleşmiyor.');
      setErrorSubtext('Parola alanlarını kontrol edip tekrar deneyin.');
      return;
    }
    if (password !== confirmPassword) {
      setErrorMessage('Lütfen parolanızı doğrulama alanına da girin.');
      setErrorSubtext('Yanlış yazılmış bir parola dosyanıza erişimi kalıcı olarak engelleyebilir.');
      return;
    }

    setIsProcessing(true);
    setErrorMessage(null);
    setErrorSubtext(null);
    setResult(null);
    clearPreviousDownloadUrl();

    const startedAt = performance.now();

    try {
      const salt = window.crypto.getRandomValues(new Uint8Array(SALT_BYTES));
      const iv = window.crypto.getRandomValues(new Uint8Array(IV_BYTES));

      const filenameBytes = new TextEncoder().encode(selectedFile.name);
      if (filenameBytes.length === 0 || filenameBytes.length > 65535) {
        throw new Error('Dosya adı desteklenen bayt sınırının dışında.');
      }

      const headerLength = SALT_BYTES + IV_BYTES + NAME_LENGTH_BYTES + filenameBytes.length;
      const header = new Uint8Array(headerLength);
      header.set(salt, 0);
      header.set(iv, SALT_BYTES);
      new DataView(header.buffer).setUint16(SALT_BYTES + IV_BYTES, filenameBytes.length, false);
      header.set(filenameBytes, SALT_BYTES + IV_BYTES + NAME_LENGTH_BYTES);

      const plainBuffer = await selectedFile.arrayBuffer();
      const aesKey = await deriveAesKey(password, salt, ['encrypt']);

      const encryptedBuffer = await window.crypto.subtle.encrypt(
        {
          name: 'AES-GCM',
          iv: iv as BufferSource,
          additionalData: header as BufferSource,
        },
        aesKey,
        plainBuffer
      );

      const ciphertext = new Uint8Array(encryptedBuffer);
      const packaged = new Uint8Array(header.length + ciphertext.length);
      packaged.set(header, 0);
      packaged.set(ciphertext, header.length);

      const durationMs = Math.max(1, Math.round(performance.now() - startedAt));
      const outputFilename = `${selectedFile.name}.enc`;
      const blob = new Blob([packaged], { type: 'application/octet-stream' });
      const downloadUrl = URL.createObjectURL(blob);
      lastDownloadUrlRef.current = downloadUrl;

      setTelemetry({
        saltHex: bytesToHex(salt),
        ivHex: bytesToHex(iv),
        originalName: selectedFile.name,
        filenameByteLength: filenameBytes.length,
        ciphertextByteLength: ciphertext.length,
        totalOutputBytes: packaged.length,
        inputBytes: selectedFile.size,
        durationMs,
        source: 'encrypted',
      });

      setResult({
        mode: 'encrypt',
        outputFilename,
        outputBytes: packaged.length,
        downloadUrl,
        durationMs,
      });

      triggerBrowserDownload(downloadUrl, outputFilename);
    } catch {
      setErrorMessage('Şifreleme sırasında beklenmeyen bir hata oluştu.');
      setErrorSubtext('Tarayıcınızın Web Crypto API desteği ve dosya erişimi kontrol edilmelidir.');
    } finally {
      setIsProcessing(false);
    }
  };

  const handleDecrypt = async () => {
    if (!selectedFile) {
      setErrorMessage('Lütfen şifresi çözülecek .enc dosyasını seçin.');
      setErrorSubtext(null);
      return;
    }
    if (!password) {
      setErrorMessage('Lütfen dosyanın parolasını girin.');
      setErrorSubtext(null);
      return;
    }

    setIsProcessing(true);
    setErrorMessage(null);
    setErrorSubtext(null);
    setResult(null);
    clearPreviousDownloadUrl();

    const startedAt = performance.now();

    try {
      const encryptedFileBuffer = await selectedFile.arrayBuffer();
      const data = new Uint8Array(encryptedFileBuffer);

      if (data.length < MIN_ENC_HEADER_BYTES + 1 + GCM_TAG_BYTES) {
        throw new Error('INVALID_FORMAT');
      }

      const salt = data.slice(0, SALT_BYTES);
      const iv = data.slice(SALT_BYTES, SALT_BYTES + IV_BYTES);
      const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
      const nameLen = view.getUint16(SALT_BYTES + IV_BYTES, false);

      if (nameLen === 0 || MIN_ENC_HEADER_BYTES + nameLen + GCM_TAG_BYTES > data.length) {
        throw new Error('INVALID_HEADER');
      }

      const headerEnd = MIN_ENC_HEADER_BYTES + nameLen;
      const header = data.slice(0, headerEnd);
      const filenameBytes = data.slice(MIN_ENC_HEADER_BYTES, headerEnd);
      const ciphertext = data.slice(headerEnd);

      const aesKey = await deriveAesKey(password, salt, ['decrypt']);

      const decryptedBuffer = await window.crypto.subtle.decrypt(
        {
          name: 'AES-GCM',
          iv: iv as BufferSource,
          additionalData: header as BufferSource,
        },
        aesKey,
        ciphertext
      );

      const originalName = sanitizeFilename(
        new TextDecoder('utf-8', { fatal: true }).decode(filenameBytes)
      );
      const durationMs = Math.max(1, Math.round(performance.now() - startedAt));

      const blob = new Blob([decryptedBuffer], { type: 'application/octet-stream' });
      const downloadUrl = URL.createObjectURL(blob);
      lastDownloadUrlRef.current = downloadUrl;

      setTelemetry({
        saltHex: bytesToHex(salt),
        ivHex: bytesToHex(iv),
        originalName,
        filenameByteLength: filenameBytes.length,
        ciphertextByteLength: ciphertext.length,
        totalOutputBytes: decryptedBuffer.byteLength,
        inputBytes: data.length,
        durationMs,
        source: 'decrypted',
      });

      setResult({
        mode: 'decrypt',
        outputFilename: originalName,
        outputBytes: decryptedBuffer.byteLength,
        downloadUrl,
        durationMs,
      });

      triggerBrowserDownload(downloadUrl, originalName);
    } catch {
      setErrorMessage('Hatalı parola veya bozuk dosya!');
      setErrorSubtext(
        'AES-256-GCM kimlik doğrulaması başarısız oldu. Parola yanlış girilmiş ya da şifreli dosyanın içeriği değiştirilmiş olabilir.'
      );
    } finally {
      setIsProcessing(false);
    }
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!cryptoSupported || isProcessing) return;
    if (mode === 'encrypt') {
      void handleEncrypt();
    } else {
      void handleDecrypt();
    }
  };

  const passwordStrength = evaluatePasswordStrength(password);
  const passwordMismatch =
    mode === 'encrypt' && confirmPassword.length > 0 && password !== confirmPassword;

  const canSubmit =
    cryptoSupported &&
    !isProcessing &&
    selectedFile !== null &&
    password.length > 0 &&
    (mode === 'decrypt' || (confirmPassword.length > 0 && password === confirmPassword));

  return (
    <div className="min-h-screen flex flex-col text-slate-100">
      {/* Üst Başlık Çubuğu */}
      <header className="border-b border-slate-800/80 bg-[#070B12]/90 backdrop-blur-md">
        <div className="max-w-6xl mx-auto px-4 sm:px-6 lg:px-8 h-16 flex items-center justify-between gap-6">
          <div className="flex items-center gap-3 min-w-0">
            <div className="w-9 h-9 rounded-lg bg-emerald-500/10 border border-emerald-500/30 flex items-center justify-center shrink-0">
              <Shield className="w-4 h-4 text-emerald-400" aria-hidden="true" />
            </div>
            <span className="text-lg font-semibold tracking-tight text-slate-50 whitespace-nowrap">
              Kriptokasa
            </span>
          </div>

          <div className="hidden sm:flex items-center gap-2 text-xs text-slate-400 font-mono tabular-nums whitespace-nowrap shrink-0">
            <span>AES-256-GCM</span>
            <span className="text-slate-700" aria-hidden="true">·</span>
            <span>PBKDF2-SHA256</span>
            <span className="text-slate-700" aria-hidden="true">·</span>
            <span>100.000 İterasyon</span>
          </div>
        </div>
      </header>

      {/* Ana Çalışma Alanı */}
      <main className="flex-1 max-w-6xl w-full mx-auto px-4 sm:px-6 lg:px-8 py-8 sm:py-12">
        {/* Başlık ve Özet */}
        <section className="mb-8 sm:mb-10 max-w-3xl">
          <h1 className="text-2xl sm:text-4xl font-semibold tracking-tight text-slate-50 [text-wrap:balance]">
            İstemci Taraflı Dosya Şifreleme Kasası
          </h1>
          <p className="mt-3 text-sm sm:text-base text-slate-400 leading-relaxed">
            Fotoğraf, PDF, belge veya arşiv dosyalarınızı doğrudan tarayıcınızın yerleşik Web Crypto
            API motoruyla şifreleyin ve orijinal formatında geri çözün.
          </p>
        </section>

        {!cryptoSupported && (
          <div
            role="alert"
            className="mb-6 rounded-xl border border-red-500/40 bg-red-950/40 p-4 flex items-start gap-3"
          >
            <AlertTriangle className="w-5 h-5 text-red-400 shrink-0 mt-0.5" aria-hidden="true" />
            <div>
              <p className="text-sm font-semibold text-red-200">
                Web Crypto API bu ortamda kullanılamıyor
              </p>
              <p className="text-xs text-red-300/80 mt-1">
                Kriptografik işlemler için uygulamanın güvenli bir bağlantı (HTTPS veya localhost)
                üzerinden açılması gerekir.
              </p>
            </div>
          </div>
        )}

        {/* 12 Sütunlu Ana Grid */}
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 lg:gap-8 items-start">
          {/* Sol Panel: İşlem Kasası (7 sütun) */}
          <section className="lg:col-span-7 rounded-xl border border-slate-800/90 bg-[#0D131F] p-5 sm:p-7">
            {/* Çift Modlu Sekme Çubuğu */}
            <div
              role="tablist"
              aria-label="Kasa işlem modu"
              className="grid grid-cols-2 gap-1.5 p-1 rounded-lg bg-[#070B12] border border-slate-800/90 mb-6"
            >
              <button
                type="button"
                role="tab"
                aria-selected={mode === 'encrypt'}
                onClick={() => handleModeSwitch('encrypt')}
                className={`min-h-[44px] px-3 py-2 rounded-md text-xs sm:text-sm font-medium flex items-center justify-center gap-2 transition-colors whitespace-nowrap focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-500/70 ${
                  mode === 'encrypt'
                    ? 'bg-emerald-500/15 text-emerald-300 border border-emerald-500/35'
                    : 'text-slate-400 hover:text-slate-200 border border-transparent'
                }`}
              >
                <Lock className="w-4 h-4 shrink-0" aria-hidden="true" />
                <span>Dosya Şifrele (Encrypt)</span>
              </button>

              <button
                type="button"
                role="tab"
                aria-selected={mode === 'decrypt'}
                onClick={() => handleModeSwitch('decrypt')}
                className={`min-h-[44px] px-3 py-2 rounded-md text-xs sm:text-sm font-medium flex items-center justify-center gap-2 transition-colors whitespace-nowrap focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-500/70 ${
                  mode === 'decrypt'
                    ? 'bg-emerald-500/15 text-emerald-300 border border-emerald-500/35'
                    : 'text-slate-400 hover:text-slate-200 border border-transparent'
                }`}
              >
                <Unlock className="w-4 h-4 shrink-0" aria-hidden="true" />
                <span>Şifre Çöz (Decrypt)</span>
              </button>
            </div>

            <form onSubmit={handleSubmit} className="space-y-6">
              {/* Sürükle-Bırak Dosya Seçim Alanı */}
              <div>
                <div className="flex items-center justify-between mb-2">
                  <label className="text-sm font-medium text-slate-200">
                    {mode === 'encrypt' ? 'Şifrelenecek Dosya' : 'Şifreli Dosya (.enc)'}
                  </label>
                  <span className="text-xs text-slate-500">
                    {mode === 'encrypt' ? 'Tüm dosya türleri desteklenir' : '.enc paketi seçin'}
                  </span>
                </div>

                <input
                  ref={fileInputRef}
                  type="file"
                  accept={mode === 'decrypt' ? '.enc,application/octet-stream,*/*' : '*/*'}
                  onChange={(e) => handleFileSelect(e.target.files?.[0] ?? null)}
                  className="sr-only"
                  aria-label={mode === 'encrypt' ? 'Şifrelenecek dosya seç' : 'Şifreli dosya seç'}
                />

                {!selectedFile ? (
                  <div
                    role="button"
                    tabIndex={0}
                    onClick={() => fileInputRef.current?.click()}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter' || e.key === ' ') {
                        e.preventDefault();
                        fileInputRef.current?.click();
                      }
                    }}
                    onDrop={handleDrop}
                    onDragOver={handleDragOver}
                    onDragEnter={handleDragOver}
                    onDragLeave={handleDragLeave}
                    className={`group cursor-pointer rounded-xl border border-dashed px-6 py-10 text-center transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-500/70 ${
                      isDragging
                        ? 'border-emerald-400 bg-emerald-500/10'
                        : 'border-slate-700/90 bg-[#080D16] hover:border-slate-500 hover:bg-[#0A111D]'
                    }`}
                  >
                    <div className="w-12 h-12 mx-auto rounded-xl bg-slate-900 border border-slate-800 flex items-center justify-center mb-4 group-hover:border-emerald-500/40 transition-colors">
                      {mode === 'encrypt' ? (
                        <Upload className="w-5 h-5 text-emerald-400" aria-hidden="true" />
                      ) : (
                        <FileKey2 className="w-5 h-5 text-emerald-400" aria-hidden="true" />
                      )}
                    </div>
                    <p className="text-sm font-medium text-slate-200">
                      {isDragging
                        ? 'Dosyayı buraya bırakın'
                        : mode === 'encrypt'
                          ? 'Dosyayı sürükleyip bırakın veya cihazdan seçin'
                          : '.enc uzantılı şifreli dosyayı sürükleyip bırakın'}
                    </p>
                    <p className="mt-1.5 text-xs text-slate-400">
                      Fotoğraf, PDF, metin, arşiv veya ikili dosyalar · Boyut sınırı yalnızca tarayıcı belleğiyle sınırlıdır
                    </p>
                  </div>
                ) : (
                  <div className="rounded-xl border border-slate-700/80 bg-[#080D16] p-4 flex items-center justify-between gap-4">
                    <div className="flex items-center gap-3.5 min-w-0">
                      <div className="w-10 h-10 rounded-lg bg-emerald-500/10 border border-emerald-500/25 flex items-center justify-center shrink-0">
                        {mode === 'encrypt' ? (
                          <FileText className="w-5 h-5 text-emerald-400" aria-hidden="true" />
                        ) : (
                          <FileLock2 className="w-5 h-5 text-emerald-400" aria-hidden="true" />
                        )}
                      </div>
                      <div className="min-w-0">
                        <p className="text-sm font-medium text-slate-100 truncate" title={selectedFile.name}>
                          {selectedFile.name}
                        </p>
                        <p className="text-xs text-slate-400 font-mono tabular-nums mt-0.5">
                          {formatBytes(selectedFile.size)}
                          <span className="mx-1.5 text-slate-600" aria-hidden="true">·</span>
                          <span>{selectedFile.type || 'İkili veri (application/octet-stream)'}</span>
                        </p>
                      </div>
                    </div>

                    <div className="flex items-center gap-1.5 shrink-0">
                      <button
                        type="button"
                        onClick={() => fileInputRef.current?.click()}
                        className="px-3 py-1.5 rounded-md text-xs font-medium text-slate-300 hover:text-slate-100 hover:bg-slate-800/80 transition-colors whitespace-nowrap"
                      >
                        Değiştir
                      </button>
                      <button
                        type="button"
                        onClick={() => handleFileSelect(null)}
                        aria-label="Seçili dosyayı kaldır"
                        className="p-2 rounded-md text-slate-400 hover:text-red-300 hover:bg-red-500/10 transition-colors"
                      >
                        <X className="w-4 h-4" aria-hidden="true" />
                      </button>
                    </div>
                  </div>
                )}
              </div>

              {/* Parola Alanları */}
              <div className="space-y-4">
                <div>
                  <div className="flex items-center justify-between gap-2 mb-2">
                    <label htmlFor="vault-password" className="text-sm font-medium text-slate-200">
                      {mode === 'encrypt' ? 'Şifreleme Parolası' : 'Çözme Parolası'}
                    </label>
                    {mode === 'encrypt' && (
                      <div className="flex items-center gap-3">
                        {password && (
                          <button
                            type="button"
                            onClick={() => handleCopy(password, 'password')}
                            className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-400 hover:text-emerald-300 transition-colors whitespace-nowrap"
                          >
                            {copiedField === 'password' ? (
                              <>
                                <Check className="w-3.5 h-3.5 text-emerald-400" aria-hidden="true" />
                                <span className="text-emerald-400">Kopyalandı</span>
                              </>
                            ) : (
                              <>
                                <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                                <span>Kopyala</span>
                              </>
                            )}
                          </button>
                        )}
                        <button
                          type="button"
                          onClick={handleGeneratePassword}
                          className="inline-flex items-center gap-1.5 text-xs font-medium text-emerald-400 hover:text-emerald-300 transition-colors whitespace-nowrap"
                        >
                          <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />
                          <span>Güçlü Parola Üret</span>
                        </button>
                      </div>
                    )}
                  </div>

                  <div className="relative">
                    <KeyRound
                      className="w-4 h-4 text-slate-500 absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none"
                      aria-hidden="true"
                    />
                    <input
                      id="vault-password"
                      type={showPassword ? 'text' : 'password'}
                      value={password}
                      onChange={(e) => {
                        setPassword(e.target.value);
                        if (errorMessage) {
                          setErrorMessage(null);
                          setErrorSubtext(null);
                        }
                      }}
                      autoComplete={mode === 'encrypt' ? 'new-password' : 'current-password'}
                      placeholder={
                        mode === 'encrypt'
                          ? 'En az 12 karakterli güçlü bir parola belirleyin'
                          : 'Dosyayı şifrelerken kullandığınız parolayı girin'
                      }
                      className="w-full min-h-[44px] pl-10 pr-11 py-2.5 rounded-lg bg-[#080D16] border border-slate-700/90 text-sm text-slate-100 placeholder:text-slate-500 font-mono focus:outline-none focus:border-emerald-500/80 focus:ring-2 focus:ring-emerald-500/20 transition-colors"
                    />
                    <button
                      type="button"
                      onClick={() => setShowPassword((prev) => !prev)}
                      aria-label={showPassword ? 'Parolayı gizle' : 'Parolayı göster'}
                      className="absolute right-2 top-1/2 -translate-y-1/2 p-2 rounded-md text-slate-400 hover:text-slate-200 transition-colors"
                    >
                      {showPassword ? (
                        <EyeOff className="w-4 h-4" aria-hidden="true" />
                      ) : (
                        <Eye className="w-4 h-4" aria-hidden="true" />
                      )}
                    </button>
                  </div>

                  {/* Parola Gücü Göstergesi (Yalnızca Şifreleme Modunda) */}
                  {mode === 'encrypt' && password.length > 0 && (
                    <div className="mt-2.5 flex items-center gap-3">
                      <div className="flex-1 grid grid-cols-4 gap-1.5">
                        {[1, 2, 3, 4].map((step) => (
                          <div
                            key={step}
                            className={`h-1 rounded-full transition-colors ${
                              passwordStrength.level >= step
                                ? passwordStrength.barClass
                                : 'bg-slate-800'
                            }`}
                          />
                        ))}
                      </div>
                      <span
                        className={`text-xs font-medium whitespace-nowrap ${passwordStrength.textClass}`}
                      >
                        Parola Gücü: {passwordStrength.label}
                      </span>
                    </div>
                  )}
                </div>

                {/* Parola Doğrulama Alanı (Şifreleme Modunda) */}
                {mode === 'encrypt' && (
                  <div>
                    <label
                      htmlFor="vault-password-confirm"
                      className="block text-sm font-medium text-slate-200 mb-2"
                    >
                      Parolayı Doğrula
                    </label>
                    <input
                      id="vault-password-confirm"
                      type={showPassword ? 'text' : 'password'}
                      value={confirmPassword}
                      onChange={(e) => {
                        setConfirmPassword(e.target.value);
                        if (errorMessage) {
                          setErrorMessage(null);
                          setErrorSubtext(null);
                        }
                      }}
                      autoComplete="new-password"
                      placeholder="Parolanızı tekrar girin"
                      className={`w-full min-h-[44px] px-3.5 py-2.5 rounded-lg bg-[#080D16] border text-sm text-slate-100 placeholder:text-slate-500 font-mono focus:outline-none focus:ring-2 transition-colors ${
                        passwordMismatch
                          ? 'border-red-500/70 focus:border-red-500 focus:ring-red-500/20'
                          : 'border-slate-700/90 focus:border-emerald-500/80 focus:ring-emerald-500/20'
                      }`}
                    />
                    {passwordMismatch && (
                      <p className="mt-1.5 text-xs text-red-400">
                        Parolalar eşleşmiyor. Lütfen aynı parolayı girin.
                      </p>
                    )}
                  </div>
                )}
              </div>

              {/* Hata Uyarı Kartı (Kırmızı) */}
              {errorMessage && (
                <div
                  role="alert"
                  className="rounded-xl border border-red-500/50 bg-red-950/50 p-4 flex items-start gap-3"
                >
                  <AlertTriangle
                    className="w-5 h-5 text-red-400 shrink-0 mt-0.5"
                    aria-hidden="true"
                  />
                  <div className="min-w-0">
                    <p className="text-sm font-semibold text-red-200">{errorMessage}</p>
                    {errorSubtext && (
                      <p className="mt-1 text-xs text-red-300/85 leading-relaxed">{errorSubtext}</p>
                    )}
                  </div>
                </div>
              )}

              {/* Başarı Kartı */}
              {result && (
                <div
                  role="status"
                  className="rounded-xl border border-emerald-500/40 bg-emerald-950/35 p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-4"
                >
                  <div className="flex items-start gap-3 min-w-0">
                    <CheckCircle2
                      className="w-5 h-5 text-emerald-400 shrink-0 mt-0.5"
                      aria-hidden="true"
                    />
                    <div className="min-w-0">
                      <p className="text-sm font-semibold text-emerald-200">
                        {result.mode === 'encrypt'
                          ? 'Dosya başarıyla şifrelendi ve indirildi'
                          : 'Dosya şifresi başarıyla çözüldü ve indirildi'}
                      </p>
                      <p className="mt-1 text-xs text-slate-300 font-mono tabular-nums truncate">
                        {result.outputFilename} · {formatBytes(result.outputBytes)} · {result.durationMs} ms
                      </p>
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() => triggerBrowserDownload(result.downloadUrl, result.outputFilename)}
                    className="min-h-[40px] px-3.5 py-2 rounded-lg border border-emerald-500/40 bg-emerald-500/15 hover:bg-emerald-500/25 text-xs font-medium text-emerald-200 inline-flex items-center justify-center gap-1.5 transition-colors whitespace-nowrap shrink-0"
                  >
                    <Download className="w-3.5 h-3.5" aria-hidden="true" />
                    <span>Tekrar İndir</span>
                  </button>
                </div>
              )}

              {/* Ana İşlem Butonu */}
              <button
                type="submit"
                disabled={!canSubmit}
                className="w-full min-h-[48px] px-5 py-3 rounded-lg bg-emerald-500 hover:bg-emerald-400 disabled:bg-slate-800 disabled:text-slate-500 disabled:cursor-not-allowed text-slate-950 font-semibold text-sm flex items-center justify-center gap-2 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400 focus-visible:ring-offset-2 focus-visible:ring-offset-[#0D131F]"
              >
                {isProcessing ? (
                  <>
                    <RefreshCw className="w-4 h-4 animate-spin" aria-hidden="true" />
                    <span>
                      {mode === 'encrypt'
                        ? 'PBKDF2 Anahtarı Türetiliyor ve Şifreleniyor...'
                        : 'Anahtar Doğrulanıyor ve Şifre Çözülüyor...'}
                    </span>
                  </>
                ) : mode === 'encrypt' ? (
                  <>
                    <Lock className="w-4 h-4" aria-hidden="true" />
                    <span>Dosyayı Şifrele ve İndir (.enc)</span>
                  </>
                ) : (
                  <>
                    <Unlock className="w-4 h-4" aria-hidden="true" />
                    <span>Şifreyi Çöz ve Orijinal Dosyayı İndir</span>
                  </>
                )}
              </button>
            </form>
          </section>

          {/* Sağ Panel: Güvenlik ve Teknik Detay Paneli (5 sütun) */}
          <aside className="lg:col-span-5 rounded-xl border border-slate-800/90 bg-[#0D131F] p-5 sm:p-7 space-y-6">
            <div>
              <h2 className="text-base font-semibold text-slate-100">
                Güvenlik ve Teknik Detay Paneli
              </h2>
              <p className="mt-1 text-xs text-slate-400 leading-relaxed">
                Her şifreleme işleminde kriptografik olarak güvenli rastgele Salt ve IV değerleri
                üretilir.
              </p>
            </div>

            {/* Salt & IV Hex Gösterimi */}
            <div className="space-y-4 pt-4 border-t border-slate-800/80">
              {/* Salt */}
              <div>
                <div className="flex items-center justify-between gap-2 mb-1.5">
                  <span className="text-xs font-medium text-slate-300">
                    Salt (Tuz) · 16 Bayt (128-bit Hex)
                  </span>
                  {telemetry?.saltHex && (
                    <button
                      type="button"
                      onClick={() => handleCopy(telemetry.saltHex, 'salt')}
                      className="inline-flex items-center gap-1 text-xs text-slate-400 hover:text-emerald-300 transition-colors whitespace-nowrap"
                    >
                      {copiedField === 'salt' ? (
                        <>
                          <Check className="w-3.5 h-3.5 text-emerald-400" aria-hidden="true" />
                          <span className="text-emerald-400">Kopyalandı</span>
                        </>
                      ) : (
                        <>
                          <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                          <span>Kopyala</span>
                        </>
                      )}
                    </button>
                  )}
                </div>
                <div className="rounded-lg bg-[#070B12] border border-slate-800/90 px-3.5 py-3 font-mono text-xs tabular-nums tracking-wider break-all min-h-[44px] flex items-center">
                  {telemetry?.saltHex ? (
                    <span className="text-emerald-300">{formatHexGrouped(telemetry.saltHex)}</span>
                  ) : (
                    <span className="text-slate-500">
                      İşlem başlatıldığında 16 baytlık Salt Hex burada görünür
                    </span>
                  )}
                </div>
              </div>

              {/* IV */}
              <div>
                <div className="flex items-center justify-between gap-2 mb-1.5">
                  <span className="text-xs font-medium text-slate-300">
                    IV (Başlatma Vektörü) · 12 Bayt (96-bit Hex)
                  </span>
                  {telemetry?.ivHex && (
                    <button
                      type="button"
                      onClick={() => handleCopy(telemetry.ivHex, 'iv')}
                      className="inline-flex items-center gap-1 text-xs text-slate-400 hover:text-emerald-300 transition-colors whitespace-nowrap"
                    >
                      {copiedField === 'iv' ? (
                        <>
                          <Check className="w-3.5 h-3.5 text-emerald-400" aria-hidden="true" />
                          <span className="text-emerald-400">Kopyalandı</span>
                        </>
                      ) : (
                        <>
                          <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                          <span>Kopyala</span>
                        </>
                      )}
                    </button>
                  )}
                </div>
                <div className="rounded-lg bg-[#070B12] border border-slate-800/90 px-3.5 py-3 font-mono text-xs tabular-nums tracking-wider break-all min-h-[44px] flex items-center">
                  {telemetry?.ivHex ? (
                    <span className="text-sky-300">{formatHexGrouped(telemetry.ivHex)}</span>
                  ) : (
                    <span className="text-slate-500">
                      İşlem başlatıldığında 12 baytlık IV Hex burada görünür
                    </span>
                  )}
                </div>
              </div>
            </div>

            {/* İkili Paket Yapısı (Binary Container) */}
            <div className="pt-4 border-t border-slate-800/80">
              <div className="flex items-center justify-between mb-2.5">
                <span className="text-xs font-medium text-slate-300 flex items-center gap-1.5">
                  <FileCode2 className="w-3.5 h-3.5 text-slate-400" aria-hidden="true" />
                  <span>.enc İkili Paket Formatı</span>
                </span>
                {telemetry && (
                  <span className="text-xs font-mono tabular-nums text-slate-400">
                    {telemetry.source === 'inspected'
                      ? 'Başlık Okundu'
                      : `${telemetry.durationMs} ms`}
                  </span>
                )}
              </div>

              <div className="grid grid-cols-4 gap-1.5 text-center font-mono text-[11px] tabular-nums">
                <div className="rounded-md bg-emerald-500/10 border border-emerald-500/25 px-2 py-2">
                  <div className="text-emerald-300 font-medium">Salt</div>
                  <div className="text-slate-400 mt-0.5">16 B</div>
                </div>
                <div className="rounded-md bg-sky-500/10 border border-sky-500/25 px-2 py-2">
                  <div className="text-sky-300 font-medium">IV</div>
                  <div className="text-slate-400 mt-0.5">12 B</div>
                </div>
                <div className="rounded-md bg-slate-800/70 border border-slate-700/80 px-2 py-2">
                  <div className="text-slate-200 font-medium">Dosya Adı</div>
                  <div className="text-slate-400 mt-0.5">
                    {telemetry ? `${telemetry.filenameByteLength + 2} B` : '2+N B'}
                  </div>
                </div>
                <div className="rounded-md bg-slate-800/70 border border-slate-700/80 px-2 py-2">
                  <div className="text-slate-200 font-medium">Şifreli Veri</div>
                  <div className="text-slate-400 mt-0.5">
                    {telemetry ? formatBytes(telemetry.ciphertextByteLength) : 'GCM+16 B'}
                  </div>
                </div>
              </div>

              {telemetry?.originalName && (
                <p className="mt-2.5 text-xs text-slate-400 truncate">
                  Paket içi dosya adı:{' '}
                  <span className="font-mono text-slate-200">{telemetry.originalName}</span>
                </p>
              )}
            </div>

            {/* Kriptografik Özellikler Listesi */}
            <div className="pt-4 border-t border-slate-800/80">
              <h3 className="text-xs font-medium text-slate-300 mb-3">
                Kriptografik Motor Parametreleri
              </h3>
              <dl className="divide-y divide-slate-800/70 text-xs">
                <div className="py-2 flex items-center justify-between gap-4">
                  <dt className="text-slate-400">Simetrik Şifreleme</dt>
                  <dd className="font-mono text-slate-200 tabular-nums">AES-256-GCM</dd>
                </div>
                <div className="py-2 flex items-center justify-between gap-4">
                  <dt className="text-slate-400">Anahtar Türetme (KDF)</dt>
                  <dd className="font-mono text-slate-200 tabular-nums">PBKDF2 · SHA-256</dd>
                </div>
                <div className="py-2 flex items-center justify-between gap-4">
                  <dt className="text-slate-400">İterasyon Sayısı</dt>
                  <dd className="font-mono text-slate-200 tabular-nums">100.000</dd>
                </div>
                <div className="py-2 flex items-center justify-between gap-4">
                  <dt className="text-slate-400">Bütünlük Doğrulaması</dt>
                  <dd className="font-mono text-slate-200 tabular-nums">128-bit GMAC + AAD</dd>
                </div>
                <div className="py-2 flex items-center justify-between gap-4">
                  <dt className="text-slate-400">Çalışma Motoru</dt>
                  <dd className="font-mono text-slate-200">window.crypto.subtle</dd>
                </div>
              </dl>
            </div>
          </aside>
        </div>
      </main>

      {/* Alt Bilgilendirme Rozeti — Zero-Knowledge Mimarisi */}
      <footer className="border-t border-slate-800/80 bg-[#0A0F1A]">
        <div className="max-w-6xl mx-auto px-4 sm:px-6 lg:px-8 py-5">
          <div className="rounded-xl border border-emerald-500/25 bg-emerald-950/20 px-4 py-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div className="flex items-start sm:items-center gap-3">
              <div className="w-8 h-8 rounded-lg bg-emerald-500/10 border border-emerald-500/25 flex items-center justify-center shrink-0">
                <ShieldCheck className="w-4 h-4 text-emerald-400" aria-hidden="true" />
              </div>
              <p className="text-xs sm:text-sm text-slate-200 leading-relaxed">
                <strong className="font-semibold text-emerald-300">
                  Zero-Knowledge (Sıfır Bilgi) Mimarisi:
                </strong>{' '}
                Dosyalarınız sunucuya yüklenmez, tüm işlemler cihazınızın işlemcisinde gerçekleşir.
              </p>
            </div>
            <div className="hidden md:flex items-center gap-1.5 text-xs text-slate-400 whitespace-nowrap shrink-0">
              <Cpu className="w-3.5 h-3.5 text-emerald-400" aria-hidden="true" />
              <span>%100 Yerel İşlem</span>
            </div>
          </div>
        </div>
      </footer>
    </div>
  );
}
