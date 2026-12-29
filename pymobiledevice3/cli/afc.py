from pathlib import Path
from typing import Annotated

import typer
from typer_injector import InjectingTyper

from pymobiledevice3.cli.cli_common import (
    PULL_DESTINATION_HELP,
    ServiceProviderDep,
    ShellHostToolsOption,
    WebDavBindPortOption,
    WebDavHostOption,
    WebDavMountOption,
    WebDavPathArgument,
    WebDavReadonlyOption,
    async_command,
    pull_afc_file,
    run_afc_webdav_cli,
)
from pymobiledevice3.services.afc import AfcService, AfcShell

cli = InjectingTyper(
    name="afc",
    help="Browse, push, and pull files via the AFC service (/var/mobile/Media).",
    no_args_is_help=True,
)


@cli.command("shell")
@async_command
async def afc_shell(service_provider: ServiceProviderDep, tool: ShellHostToolsOption = None) -> None:
    """Open an interactive AFC shell rooted at /var/mobile/Media."""
    async with AfcService(service_provider) as afc:
        await AfcShell(afc, host_tools=tool or []).interact()


@cli.command("webdav")
@async_command
async def afc_webdav(
    service_provider: ServiceProviderDep,
    path: WebDavPathArgument = "/",
    mount: WebDavMountOption = False,
    host: WebDavHostOption = "127.0.0.1",
    bind_port: WebDavBindPortOption = 0,
    readonly: WebDavReadonlyOption = False,
) -> None:
    """Serve /var/mobile/Media over WebDAV for local mounting (e.g. in Finder)."""
    async with AfcService(lockdown=service_provider) as afc:
        label = f"pmd-{service_provider.udid or 'device'}-afc"
        await run_afc_webdav_cli(
            afc, path=path, mount=mount, host=host, bind_port=bind_port, readonly=readonly, label=label
        )


@cli.command("pull")
@async_command
async def afc_pull(
    service_provider: ServiceProviderDep,
    remote_file: Annotated[str, typer.Argument(help="File or directory on the device, relative to /var/mobile/Media.")],
    local_file: Annotated[Path, typer.Argument(help=PULL_DESTINATION_HELP)],
    ignore_errors: Annotated[
        bool,
        typer.Option(
            "--ignore-errors",
            "-i",
            help="Continue downloading even if some files error (best-effort pull).",
        ),
    ] = False,
) -> None:
    """Download a file or directory (recursively) from /var/mobile/Media."""
    async with AfcService(lockdown=service_provider) as afc:
        await pull_afc_file(afc, remote_file, local_file, ignore_errors)


@cli.command("push")
@async_command
async def afc_push(
    service_provider: ServiceProviderDep,
    local_file: Annotated[Path, typer.Argument(help="Local file or directory to upload.")],
    remote_file: Annotated[
        str, typer.Argument(help="Destination on the device, relative to /var/mobile/Media (may be a directory).")
    ],
) -> None:
    """Upload a local file or directory (recursively) into /var/mobile/Media.

    An existing file at the destination is overwritten.
    """
    async with AfcService(lockdown=service_provider) as afc:
        await afc.push(str(local_file), remote_file)


@cli.command("ls")
@async_command
async def afc_ls(
    service_provider: ServiceProviderDep,
    remote_file: Annotated[str, typer.Argument(help="Directory on the device, relative to /var/mobile/Media.")],
    recursive: Annotated[
        bool,
        typer.Option("--recursive", "-r", help="Recurse into subdirectories when listing."),
    ] = False,
) -> None:
    """List files under /var/mobile/Media (optionally recursively)."""
    async with AfcService(lockdown=service_provider) as afc:
        async for path in afc.dirlist(remote_file, -1 if recursive else 1):
            print(path)


@cli.command("rm")
@async_command
async def afc_rm(
    service_provider: ServiceProviderDep,
    remote_file: Annotated[str, typer.Argument(help="File or directory on the device, relative to /var/mobile/Media.")],
) -> None:
    """Delete a file or a whole directory tree under /var/mobile/Media (no confirmation)."""
    async with AfcService(lockdown=service_provider) as afc:
        await afc.rm(remote_file)
