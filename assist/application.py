"""Single foreground entry point for the reference implementation, including PyInstaller."""
import sys

def main():
    command=sys.argv.pop(1) if len(sys.argv)>1 else 'practice'
    if command=='practice':
        import hub
        sys.argv.append('--open')
        hub.main()
    elif command=='server':
        import hub
        if len(sys.argv)!=2:raise SystemExit('Expected server <server directory>')
        sys.argv.insert(1,'--server')
        hub.main()
    elif command=='_local_picker':
        import local_picker
        local_picker.main()
    elif command=='host':
        import desktop
        if len(sys.argv)==2 and not sys.argv[1].startswith('-'):sys.argv.insert(1,'--client')
        desktop.main()
    elif command=='provision':
        import provision
        provision.main()
    elif command=='test' and not getattr(sys,'frozen',False):
        import run_checks
        run_checks.main()
    else:
        print('AEGIS Assist  |  attended engineering build')
        print('practice [--port 8765]   Local hub and browser')
        print('host [client-folder]     Desktop host, or local practice if omitted')
        print('server server-folder     Start a provisioned mTLS hub')
        print('provision --help         Offline provisioning commands')
        if not getattr(sys,'frozen',False):print('test                     Protocol and desktop integration tests')
        if command not in ('-h','--help'):raise SystemExit(2)

if __name__=='__main__':
    try:main()
    except KeyboardInterrupt:pass
    except (ValueError,OSError) as e:raise SystemExit(f'AEGIS stopped. {e}') from None
