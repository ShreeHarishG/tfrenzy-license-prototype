"""High-level TFrenzy Shield v0.23 zero-disk runtime for PyTorch, SafeTensors, images & raw assets."""

from __future__ import annotations

import gc
import importlib.abc
import importlib.machinery
import importlib.util
import io
import json
import os
import pickle
import sys
import threading
import types
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, List, Mapping, Optional, Sequence, Tuple, Union

from .asset_cipher import (
    TFENC_SUFFIX,
    decrypt_asset_into_buffer,
    open_wiped_stream,
    wipe_bytearray,
)
from .errors import ShieldVerificationError
from .mem_guard import assert_no_debugger, harden_process_memory
from .ui_client import require_licensed_client_ui
from .ui_streamlit import require_licensed_streamlit_ui
from .verifier import VerificationResult, verify_license_file


class ShieldRuntime:
    """
    Developer-friendly client runtime combining offline license verification
    with zero-disk in-memory decryption for .pt/.safetensors models, images, and raw files.
    """

    def __init__(
        self,
        *,
        product_id: str,
        keyring: Optional[Mapping[str, Union[str, Mapping[str, Any]]]] = None,
        keyring_path: Optional[Union[str, Path]] = None,
        license_path: Optional[Union[str, Path]] = None,
        data_dir: Optional[Union[str, Path]] = None,
        allow_plaintext_fallback: bool = False,
        anti_debug: Optional[bool] = None,
    ) -> None:
        if not product_id or not product_id.strip():
            raise ValueError("product_id must be a non-empty string.")
        self.product_id = product_id.strip()
        self.keyring = keyring
        self.keyring_path = keyring_path
        self.license_path = license_path
        self.data_dir = data_dir
        self.allow_plaintext_fallback = allow_plaintext_fallback
        if anti_debug is None:
            self.anti_debug = os.environ.get("TFRENZY_SHIELD_ANTI_DEBUG", "").strip() == "1"
        else:
            self.anti_debug = anti_debug
        self._last_result: Optional[VerificationResult] = None

    @classmethod
    def for_production(
        cls,
        *,
        product_id: str,
        keyring_path: Optional[Union[str, Path]] = None,
        license_path: Optional[Union[str, Path]] = None,
        data_dir: Optional[Union[str, Path]] = None,
    ) -> "ShieldRuntime":
        """
        Hardened runtime preset: disables Linux core dumps, enforces anti-debug inspection
        checks, disables plaintext fallback, and requires an active hardware-bound license.
        """
        harden_process_memory()
        runtime = cls(
            product_id=product_id,
            keyring_path=keyring_path,
            license_path=license_path,
            data_dir=data_dir,
            allow_plaintext_fallback=False,
            anti_debug=True,
        )
        runtime.require_active(require_asset_keys=False)
        return runtime

    @classmethod
    def for_app(
        cls,
        *,
        product_id: str,
        keyring_path: Optional[Union[str, Path]] = None,
        license_path: Optional[Union[str, Path]] = None,
        data_dir: Optional[Union[str, Path]] = None,
        require_password: bool = False,
        anti_debug: bool = False,
        allow_plaintext_fallback: bool = False,
        open_browser: bool = True,
    ) -> "ShieldRuntime":
        """
        Zero-bloat drop-in for ANY Python app (OpenCV, YOLO, FastAPI, CLI, desktop):
        - If already licensed (and no password prompt needed), returns in <2 ms with zero UI overhead.
        - Otherwise opens a tiny temporary Client Activation & Password UI window, waits until
          activated/unlocked, shuts the UI server down to free RAM, and returns the ready runtime.
        """
        if anti_debug:
            harden_process_memory()
        require_licensed_client_ui(
            product_id=product_id,
            keyring_path=keyring_path,
            license_path=license_path,
            data_dir=data_dir,
            require_password=require_password,
            open_browser=open_browser,
        )
        runtime = cls(
            product_id=product_id,
            keyring_path=keyring_path,
            license_path=license_path,
            data_dir=data_dir,
            allow_plaintext_fallback=allow_plaintext_fallback,
            anti_debug=anti_debug,
        )
        runtime.require_active(require_asset_keys=False)
        return runtime

    @classmethod
    def for_streamlit(
        cls,
        *,
        product_id: str,
        keyring_path: Optional[Union[str, Path]] = None,
        license_path: Optional[Union[str, Path]] = None,
        data_dir: Optional[Union[str, Path]] = None,
        require_password: bool = False,
        allow_plaintext_fallback: bool = False,
    ) -> "ShieldRuntime":
        """
        Verifies license (showing the Hikvision-style activation/recovery UI via st.stop() if needed),
        then returns an initialized ShieldRuntime ready to decrypt models and assets in memory.
        """
        require_licensed_streamlit_ui(
            product_id=product_id,
            keyring_path=keyring_path,
            license_path=license_path,
            data_dir=data_dir,
            require_password=require_password,
        )
        runtime = cls(
            product_id=product_id,
            keyring_path=keyring_path,
            license_path=license_path,
            data_dir=data_dir,
            allow_plaintext_fallback=allow_plaintext_fallback,
        )
        runtime.require_active(require_asset_keys=False)
        return runtime

    def verify(self) -> VerificationResult:
        """Runs full offline license verification (signature, revocation, expiry, clock rollback)."""
        res = verify_license_file(
            self.license_path,
            keyring=self.keyring,
            keyring_path=self.keyring_path,
            expected_product_id=self.product_id,
            data_dir=self.data_dir,
        )
        self._last_result = res
        return res

    def require_active(self, *, require_asset_keys: bool = True) -> VerificationResult:
        """Ensures the current license is valid, enforces anti-debug if enabled, and checks asset keys."""
        if self.anti_debug:
            assert_no_debugger()
        res = self.verify()
        if not res.valid or res.license is None:
            raise ShieldVerificationError(res.code, res.message, res.details)
        if require_asset_keys and not res.asset_keys:
            raise ShieldVerificationError(
                "UNKNOWN_KEY_ID",
                "Active license does not include asset decryption keys. Re-issue TFLIC2 from Vendor Studio with product asset keys enabled.",
            )
        return res

    @property
    def last_license(self) -> Optional[Dict[str, Any]]:
        return self._last_result.license if self._last_result and self._last_result.valid else None

    def resolve_asset_path(
        self,
        asset_path: Union[str, Path],
        *,
        prefer_safetensors: bool = True,
    ) -> Tuple[Path, bool]:
        """
        Resolves an asset path to its encrypted `.tfenc` counterpart when available.
        Returns `(resolved_path, is_encrypted)`.
        """
        p = Path(asset_path)
        if p.name.lower().endswith(TFENC_SUFFIX):
            if p.exists():
                return p.resolve(), True
            raise ShieldVerificationError("LICENSE_FILE_NOT_FOUND", f"Encrypted asset not found: {p}")

        if prefer_safetensors and p.suffix.lower() in {".pt", ".pth", ".bin", ".ckpt"}:
            st_enc = p.with_suffix(".safetensors" + TFENC_SUFFIX)
            if st_enc.exists():
                return st_enc.resolve(), True

        enc_candidate = Path(str(p) + TFENC_SUFFIX)
        if enc_candidate.exists():
            return enc_candidate.resolve(), True

        if self.allow_plaintext_fallback and p.exists():
            return p.resolve(), False

        raise ShieldVerificationError(
            "LICENSE_FILE_NOT_FOUND",
            f"Encrypted asset not found at {enc_candidate} (plaintext fallback is disabled).",
        )

    def decrypt_into_buffer(self, asset_path: Union[str, Path]) -> Tuple[Dict[str, Any], bytearray]:
        """Verifies active license and decrypts `.tfenc` asset directly into a mutable bytearray."""
        resolved, is_enc = self.resolve_asset_path(asset_path, prefer_safetensors=False)
        if not is_enc:
            self.require_active(require_asset_keys=False)
            raw = bytearray(resolved.read_bytes())
            return {"originalName": resolved.name, "assetType": "raw"}, raw

        res = self.require_active(require_asset_keys=True)
        return decrypt_asset_into_buffer(
            resolved,
            asset_keys=res.asset_keys or {},
            expected_product_id=self.product_id,
        )

    @contextmanager
    def open_decrypted_stream(self, asset_path: Union[str, Path]) -> Iterator[io.BufferedReader]:
        """
        Context manager yielding a zero-copy seekable binary stream over decrypted asset bytes in RAM.
        Deterministically wipes the underlying buffer on exit.
        """
        _, buf = self.decrypt_into_buffer(asset_path)
        with open_wiped_stream(buf) as stream:
            yield stream

    def decrypt_bytes(self, asset_path: Union[str, Path]) -> bytes:
        """
        Decrypts an asset (image, JSON config, small raw file) and returns immutable `bytes`.
        The intermediate mutable buffer is wiped immediately before returning.
        """
        _, buf = self.decrypt_into_buffer(asset_path)
        try:
            return bytes(buf)
        finally:
            wipe_bytearray(buf)

    def decrypt_json(self, asset_path: Union[str, Path]) -> Any:
        """Decrypts a JSON config/metadata asset entirely in RAM."""
        with self.open_decrypted_stream(asset_path) as stream:
            return json.load(stream)

    def _decrypt_python_code_object(self, script_path: Union[str, Path]) -> Tuple[Path, Any]:
        resolved, is_enc = self.resolve_asset_path(script_path, prefer_safetensors=False)
        if not is_enc:
            self.require_active(require_asset_keys=False)
            logical = resolved
            src_bytes = bytearray(resolved.read_bytes())
        else:
            res = self.require_active(require_asset_keys=True)
            _, src_bytes = decrypt_asset_into_buffer(
                resolved,
                asset_keys=res.asset_keys or {},
                expected_product_id=self.product_id,
            )
            logical = Path(str(resolved)[: -len(TFENC_SUFFIX)]) if str(resolved).endswith(TFENC_SUFFIX) else resolved

        try:
            source_str = src_bytes.decode("utf-8")
            code_obj = compile(source_str, str(logical), "exec")
            del source_str
            return logical, code_obj
        finally:
            wipe_bytearray(src_bytes)

    def import_encrypted_module(
        self,
        module_name: str,
        asset_path: Union[str, Path],
        *,
        force_reload: bool = False,
    ) -> types.ModuleType:
        """
        Decrypts an encrypted `.py.tfenc` module strictly in memory, compiles it,
        and registers it in `sys.modules[module_name]` without touching disk.
        """
        if not force_reload and module_name in sys.modules:
            self.require_active(require_asset_keys=False)
            return sys.modules[module_name]

        logical, code_obj = self._decrypt_python_code_object(asset_path)
        module = types.ModuleType(module_name)
        module.__file__ = str(logical)
        module.__package__ = module_name.rpartition(".")[0]
        module.__dict__["shield"] = self

        parent_dir = str(logical.parent)
        if parent_dir not in sys.path:
            sys.path.insert(0, parent_dir)

        sys.modules[module_name] = module
        try:
            exec(code_obj, module.__dict__)
        except Exception:
            sys.modules.pop(module_name, None)
            raise
        return module

    def run_encrypted_script(
        self,
        script_path: Union[str, Path],
        *,
        argv: Optional[Sequence[str]] = None,
        extra_globals: Optional[Mapping[str, Any]] = None,
    ) -> Dict[str, Any]:
        """
        Decrypts and runs a `.py.tfenc` entrypoint strictly in memory with `shield` injected.
        Restores `sys.argv` cleanly after execution.
        """
        logical, code_obj = self._decrypt_python_code_object(script_path)
        parent_dir = str(logical.parent)
        if parent_dir not in sys.path:
            sys.path.insert(0, parent_dir)

        exec_globals: Dict[str, Any] = {
            "__name__": "__main__",
            "__file__": str(logical),
            "__package__": None,
            "shield": self,
        }
        if extra_globals:
            exec_globals.update(extra_globals)

        self.install_import_hook(logical.parent)
        prev_argv = sys.argv[:]
        try:
            if argv is not None:
                sys.argv = [str(logical), *argv]
            else:
                sys.argv = [str(logical), *prev_argv[1:]]
            exec(code_obj, exec_globals)
        finally:
            sys.argv = prev_argv
        return exec_globals

    def install_import_hook(self, *search_dirs: Union[str, Path]) -> None:
        """
        Installs a `sys.meta_path` importer so encrypted `.py.tfenc` modules inside `search_dirs`
        can be imported via standard Python `import` statements without plaintext `.py` files.
        """
        dirs = [Path(d).resolve() for d in search_dirs] if search_dirs else [Path.cwd().resolve()]
        for finder in sys.meta_path:
            if isinstance(finder, _EncryptedModuleFinder) and finder.runtime is self:
                for d in dirs:
                    if d not in finder.search_dirs:
                        finder.search_dirs.append(d)
                return
        sys.meta_path.insert(0, _EncryptedModuleFinder(self, dirs))

    def load_image(self, asset_path: Union[str, Path]) -> Any:
        """Decrypts an encrypted image into memory and loads an eager PIL.Image.Image."""
        from PIL import Image

        with self.open_decrypted_stream(asset_path) as stream:
            img = Image.open(stream)
            img.load()
            return img

    def load_pickle(self, asset_path: Union[str, Path]) -> Any:
        """
        Decrypts a legacy `.pkl` asset into RAM and unpickles it without writing to disk.
        Note: Prefer JSON or SafeTensors for untrusted inputs; TFENC1 authenticates origin via AES-GCM.
        """
        with self.open_decrypted_stream(asset_path) as stream:
            return pickle.load(stream)

    def load_state_dict(
        self,
        asset_path: Union[str, Path],
        *,
        map_location: Any = "cpu",
        weights_only: bool = True,
        prefer_safetensors: bool = True,
    ) -> Dict[str, Any]:
        """
        Decrypts `.safetensors.tfenc` or `.pt.tfenc` directly in memory and returns a PyTorch state_dict.
        Plaintext weights never touch disk and buffers are wiped after loading.
        """
        import torch

        resolved, is_enc = self.resolve_asset_path(
            asset_path, prefer_safetensors=prefer_safetensors
        )
        if not is_enc:
            self.require_active(require_asset_keys=False)
            if resolved.suffix.lower() == ".safetensors":
                from safetensors.torch import load_file

                state = load_file(str(resolved), device="cpu")
                return _move_tensors_if_needed(state, map_location)
            return torch.load(str(resolved), map_location=map_location, weights_only=weights_only)

        res = self.require_active(require_asset_keys=True)
        header, buf = decrypt_asset_into_buffer(
            resolved,
            asset_keys=res.asset_keys or {},
            expected_product_id=self.product_id,
        )
        asset_type = header.get("assetType")
        if asset_type == "safetensors" or header.get("originalName", "").lower().endswith(".safetensors"):
            from safetensors.torch import load as safetensors_load

            raw_bytes: Optional[bytes] = None
            try:
                raw_bytes = bytes(buf)
                wipe_bytearray(buf)
                state = safetensors_load(raw_bytes)
                return _move_tensors_if_needed(state, map_location)
            finally:
                wipe_bytearray(buf)
                raw_bytes = None
                gc.collect()

        with open_wiped_stream(buf) as stream:
            return torch.load(stream, map_location=map_location, weights_only=weights_only)

    @contextmanager
    def ephemeral_torch_model(
        self,
        asset_path: Union[str, Path],
        model_factory: Optional[Callable[[], Any]] = None,
        *,
        map_location: Any = "cpu",
        weights_only: bool = True,
        strict: bool = True,
        prefer_safetensors: bool = True,
    ) -> Iterator[Any]:
        """
        Loads an encrypted PyTorch model only for the duration of the `with` block, then drops
        references and flushes RAM + GPU CUDA VRAM caches on exit to reduce idle memory exposure.
        """
        import torch

        model = self.load_torch_model(
            asset_path,
            model_factory=model_factory,
            map_location=map_location,
            weights_only=weights_only,
            strict=strict,
            prefer_safetensors=prefer_safetensors,
        )
        try:
            yield model
        finally:
            try:
                if hasattr(model, "to"):
                    model.to("meta")
            except Exception:
                pass
            del model
            gc.collect()
            if torch.cuda.is_available():
                torch.cuda.empty_cache()

    @contextmanager
    def ephemeral_yolo_model(
        self,
        asset_path: Union[str, Path],
        *,
        task: Optional[str] = None,
        verbose: bool = False,
    ) -> Iterator[Any]:
        """
        Loads an encrypted Ultralytics YOLO `.pt.tfenc` model for the `with` block only,
        then explicitly drops references and flushes CUDA VRAM + Python GC on exit.
        """
        import torch

        yolo = self.load_yolo_model(asset_path, task=task, verbose=verbose)
        try:
            yield yolo
        finally:
            try:
                if getattr(yolo, "model", None) is not None and hasattr(yolo.model, "to"):
                    yolo.model.to("meta")
                yolo.model = None
                yolo.predictor = None
            except Exception:
                pass
            del yolo
            gc.collect()
            if torch.cuda.is_available():
                torch.cuda.empty_cache()

    def load_yolo_model(
        self,
        asset_path: Union[str, Path],
        *,
        task: Optional[str] = None,
        verbose: bool = False,
    ) -> Any:
        """
        Decrypts an encrypted Ultralytics `.pt.tfenc` checkpoint completely in memory
        and returns an initialized `ultralytics.YOLO` model without touching disk.
        """
        import torch
        import ultralytics.nn.tasks as utasks
        from ultralytics import YOLO

        resolved, is_enc = self.resolve_asset_path(asset_path, prefer_safetensors=False)
        if not is_enc:
            self.require_active(require_asset_keys=False)
            return YOLO(str(resolved), task=task, verbose=verbose)

        res = self.require_active(require_asset_keys=True)
        _, buf = decrypt_asset_into_buffer(
            resolved,
            asset_keys=res.asset_keys or {},
            expected_product_id=self.product_id,
        )
        sentinel = f"__tfenc_{resolved.stem}.pt"
        win = hasattr(utasks, "WINDOWS") and utasks.WINDOWS

        with open_wiped_stream(buf) as stream:
            with _YOLO_LOAD_LOCK:
                orig_safe_load = utasks.torch_safe_load

                def _mem_torch_safe_load(weight: Any, safe_only: Any = None) -> Tuple[Any, str]:
                    if str(weight) == sentinel:
                        with utasks.temporary_modules(
                            modules={
                                "ultralytics.yolo.utils": "ultralytics.utils",
                                "ultralytics.yolo.v8": "ultralytics.models.yolo",
                                "ultralytics.yolo.data": "ultralytics.data",
                            },
                            attributes={
                                "ultralytics.nn.modules.block.Silence": "torch.nn.Identity",
                                "ultralytics.nn.tasks.YOLOv10DetectionModel": "ultralytics.nn.tasks.DetectionModel",
                                "ultralytics.utils.loss.v10DetectLoss": "ultralytics.utils.loss.E2EDetectLoss",
                                **(
                                    {"pathlib.PosixPath": "pathlib.WindowsPath"}
                                    if win
                                    else {"pathlib.WindowsPath": "pathlib.PosixPath"}
                                ),
                            },
                        ):
                            ckpt = torch.load(stream, map_location="cpu", weights_only=False)
                        if not isinstance(ckpt, dict):
                            ckpt = {"model": ckpt.model}
                        return ckpt, resolved.name
                    return orig_safe_load(weight, safe_only=safe_only)

                utasks.torch_safe_load = _mem_torch_safe_load
                try:
                    return YOLO(sentinel, task=task, verbose=verbose)
                finally:
                    utasks.torch_safe_load = orig_safe_load

    def load_torch_model(
        self,
        asset_path: Union[str, Path],
        model_factory: Optional[Callable[[], Any]] = None,
        *,
        map_location: Any = "cpu",
        weights_only: bool = True,
        strict: bool = True,
        prefer_safetensors: bool = True,
    ) -> Any:
        """
        Loads a PyTorch model from an encrypted `.safetensors.tfenc` or `.pt.tfenc` checkpoint in memory.
        - If `model_factory` is given, instantiates the model and calls `load_state_dict(...)`.
        - If `model_factory` is None, calls `torch.load(...)` directly (for `.pt` checkpoints).
        """
        import torch

        if model_factory is not None:
            model = model_factory()
            loaded = self.load_state_dict(
                asset_path,
                map_location=map_location,
                weights_only=weights_only,
                prefer_safetensors=prefer_safetensors,
            )
            state_dict = _extract_state_dict(loaded)
            model.load_state_dict(state_dict, strict=strict)
            model.to(map_location)
            model.eval()
            return model

        resolved, is_enc = self.resolve_asset_path(
            asset_path, prefer_safetensors=prefer_safetensors
        )
        if not is_enc:
            self.require_active(require_asset_keys=False)
            return torch.load(str(resolved), map_location=map_location, weights_only=weights_only)

        res = self.require_active(require_asset_keys=True)
        _, buf = decrypt_asset_into_buffer(
            resolved,
            asset_keys=res.asset_keys or {},
            expected_product_id=self.product_id,
        )
        with open_wiped_stream(buf) as stream:
            return torch.load(stream, map_location=map_location, weights_only=weights_only)

    @contextmanager
    def ephemeral_torch_model(
        self,
        asset_path: Union[str, Path],
        model_factory: Optional[Callable[[], Any]] = None,
        *,
        map_location: Any = "cpu",
        weights_only: bool = True,
        strict: bool = True,
        prefer_safetensors: bool = True,
    ) -> Iterator[Any]:
        """
        Loads an encrypted PyTorch model only for the duration of the `with` block, then drops
        references and flushes RAM + GPU CUDA VRAM caches on exit to reduce idle memory exposure.
        """
        import torch

        model = self.load_torch_model(
            asset_path,
            model_factory=model_factory,
            map_location=map_location,
            weights_only=weights_only,
            strict=strict,
            prefer_safetensors=prefer_safetensors,
        )
        try:
            yield model
        finally:
            try:
                if hasattr(model, "to"):
                    model.to("meta")
            except Exception:
                pass
            del model
            gc.collect()
            if torch.cuda.is_available():
                torch.cuda.empty_cache()

    @contextmanager
    def ephemeral_yolo_model(
        self,
        asset_path: Union[str, Path],
        *,
        task: Optional[str] = None,
        verbose: bool = False,
    ) -> Iterator[Any]:
        """
        Loads an encrypted Ultralytics YOLO `.pt.tfenc` model for the `with` block only,
        then explicitly drops references and flushes CUDA VRAM + Python GC on exit.
        """
        import torch

        yolo = self.load_yolo_model(asset_path, task=task, verbose=verbose)
        try:
            yield yolo
        finally:
            try:
                if getattr(yolo, "model", None) is not None and hasattr(yolo.model, "to"):
                    yolo.model.to("meta")
                yolo.model = None
                yolo.predictor = None
            except Exception:
                pass
            del yolo
            gc.collect()
            if torch.cuda.is_available():
                torch.cuda.empty_cache()

    def load_yolo_model(
        self,
        asset_path: Union[str, Path],
        *,
        task: Optional[str] = None,
        verbose: bool = False,
    ) -> Any:
        """
        Decrypts an encrypted Ultralytics `.pt.tfenc` checkpoint completely in memory
        and returns an initialized `ultralytics.YOLO` model without touching disk.
        """
        import torch
        import ultralytics.nn.tasks as utasks
        from ultralytics import YOLO

        resolved, is_enc = self.resolve_asset_path(asset_path, prefer_safetensors=False)
        if not is_enc:
            self.require_active(require_asset_keys=False)
            return YOLO(str(resolved), task=task, verbose=verbose)

        res = self.require_active(require_asset_keys=True)
        _, buf = decrypt_asset_into_buffer(
            resolved,
            asset_keys=res.asset_keys or {},
            expected_product_id=self.product_id,
        )
        sentinel = f"__tfenc_{resolved.stem}.pt"
        win = hasattr(utasks, "WINDOWS") and utasks.WINDOWS

        with open_wiped_stream(buf) as stream:
            with _YOLO_LOAD_LOCK:
                orig_safe_load = utasks.torch_safe_load

                def _mem_torch_safe_load(weight: Any, safe_only: Any = None) -> Tuple[Any, str]:
                    if str(weight) == sentinel:
                        with utasks.temporary_modules(
                            modules={
                                "ultralytics.yolo.utils": "ultralytics.utils",
                                "ultralytics.yolo.v8": "ultralytics.models.yolo",
                                "ultralytics.yolo.data": "ultralytics.data",
                            },
                            attributes={
                                "ultralytics.nn.modules.block.Silence": "torch.nn.Identity",
                                "ultralytics.nn.tasks.YOLOv10DetectionModel": "ultralytics.nn.tasks.DetectionModel",
                                "ultralytics.utils.loss.v10DetectLoss": "ultralytics.utils.loss.E2EDetectLoss",
                                **(
                                    {"pathlib.PosixPath": "pathlib.WindowsPath"}
                                    if win
                                    else {"pathlib.WindowsPath": "pathlib.PosixPath"}
                                ),
                            },
                        ):
                            ckpt = torch.load(stream, map_location="cpu", weights_only=False)
                        if not isinstance(ckpt, dict):
                            ckpt = {"model": ckpt.model}
                        return ckpt, resolved.name
                    return orig_safe_load(weight, safe_only=safe_only)

                utasks.torch_safe_load = _mem_torch_safe_load
                try:
                    return YOLO(sentinel, task=task, verbose=verbose)
                finally:
                    utasks.torch_safe_load = orig_safe_load

    def load_hf_model(
        self,
        model_dir: Union[str, Path],
        *,
        model_cls: Optional[Any] = None,
        config_cls: Optional[Any] = None,
        weight_filename: Optional[str] = None,
        device: Any = "cpu",
        torch_dtype: Optional[Any] = None,
        trust_remote_code: bool = True,
        strict: bool = False,
        **from_config_kwargs: Any,
    ) -> Any:
        """
        Loads a Hugging Face / Florence-2 model directory whose weights are encrypted
        (`model.safetensors.tfenc` or `pytorch_model.bin.tfenc`) completely in memory without writing
        plaintext weights to disk.
        """
        import torch
        from transformers import AutoConfig, AutoModelForCausalLM

        self.require_active(require_asset_keys=True)
        base_dir = Path(model_dir).resolve()
        if not base_dir.is_dir():
            raise ShieldVerificationError("LICENSE_FILE_NOT_FOUND", f"Model directory not found: {base_dir}")

        target_weight: Optional[Path] = None
        if weight_filename:
            target_weight = base_dir / weight_filename
        else:
            for candidate in (
                "model.safetensors.tfenc",
                "pytorch_model.bin.tfenc",
                "model.safetensors",
                "pytorch_model.bin",
            ):
                p = base_dir / candidate
                if p.exists():
                    target_weight = p
                    break

        if target_weight is None:
            raise ShieldVerificationError(
                "LICENSE_FILE_NOT_FOUND",
                f"No encrypted model weights (.safetensors.tfenc / .bin.tfenc) found in {base_dir}.",
            )

        cfg_loader = config_cls or AutoConfig
        config = cfg_loader.from_pretrained(
            str(base_dir),
            trust_remote_code=trust_remote_code,
            local_files_only=True,
        )
        mdl_cls = model_cls or AutoModelForCausalLM

        with torch.device("meta"):
            model = mdl_cls.from_config(
                config,
                trust_remote_code=trust_remote_code,
                **from_config_kwargs,
            )

        state_dict = self.load_state_dict(
            target_weight,
            map_location="cpu",
            weights_only=True,
            prefer_safetensors=True,
        )
        model.load_state_dict(state_dict, strict=strict, assign=True)
        if hasattr(model, "tie_weights"):
            model.tie_weights()
        if torch_dtype is not None:
            model = model.to(device=device, dtype=torch_dtype)
        else:
            model = model.to(device=device)
        model.eval()
        return model


_YOLO_LOAD_LOCK = threading.Lock()


class _EncryptedModuleLoader(importlib.abc.Loader):
    def __init__(self, runtime: ShieldRuntime, enc_path: Path) -> None:
        self.runtime = runtime
        self.enc_path = enc_path

    def create_module(self, spec: Any) -> Optional[types.ModuleType]:
        return None

    def exec_module(self, module: types.ModuleType) -> None:
        logical, code_obj = self.runtime._decrypt_python_code_object(self.enc_path)
        module.__file__ = str(logical)
        module.__dict__["shield"] = self.runtime
        exec(code_obj, module.__dict__)


class _EncryptedModuleFinder(importlib.abc.MetaPathFinder):
    def __init__(self, runtime: ShieldRuntime, search_dirs: List[Path]) -> None:
        self.runtime = runtime
        self.search_dirs = search_dirs

    def find_spec(
        self,
        fullname: str,
        path: Optional[Sequence[str]],
        target: Any = None,
    ) -> Optional[importlib.machinery.ModuleSpec]:
        parts = fullname.split(".")
        roots = [Path(p) for p in path] if path else self.search_dirs
        for root in roots:
            rel_base = root.joinpath(*parts)
            pkg_init = rel_base / "__init__.py.tfenc"
            if pkg_init.exists():
                loader = _EncryptedModuleLoader(self.runtime, pkg_init)
                spec = importlib.util.spec_from_loader(fullname, loader, is_package=True)
                if spec is not None:
                    spec.submodule_search_locations = [str(rel_base)]
                return spec
            mod_file = Path(f"{rel_base}.py.tfenc")
            if mod_file.exists():
                loader = _EncryptedModuleLoader(self.runtime, mod_file)
                return importlib.util.spec_from_loader(fullname, loader, is_package=False)
        return None


def _extract_state_dict(loaded: Any) -> Dict[str, Any]:
    if isinstance(loaded, dict):
        for key in ("state_dict", "model_state_dict", "model"):
            sub = loaded.get(key)
            if isinstance(sub, dict):
                return sub
        return loaded
    raise ShieldVerificationError(
        "MALFORMED_PAYLOAD",
        "Encrypted checkpoint did not contain a state_dict mapping.",
    )


def _move_tensors_if_needed(state: Dict[str, Any], map_location: Any) -> Dict[str, Any]:
    if map_location is None or str(map_location) == "cpu":
        return state
    return {k: (v.to(map_location) if hasattr(v, "to") else v) for k, v in state.items()}
