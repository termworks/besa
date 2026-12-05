# bash completion for besa
# Install as /usr/share/bash-completion/completions/besa
# or: source packaging/completions/besa.bash

_besa() {
	local cur prev cmd sub
	COMPREPLY=()
	cur="${COMP_WORDS[COMP_CWORD]}"
	prev="${COMP_WORDS[COMP_CWORD-1]}"
	cmd="${COMP_WORDS[1]:-}"
	sub="${COMP_WORDS[2]:-}"

	local top="password pw passkey pk serve sync tpm-selftest version help"
	local actions="init add insert list ls get delete rm find search grep mv move rename level recipients enroll merge rekey backup restore export import"
	local pw_actions="$actions show edit generate gen cp copy"
	local modes="passphrase tpm tpm+passphrase age"
	local uv="polkit fingerprint prompt"
	local consent="pam fingerprint prompt"

	local cred_opts="--vault --socket --local --unlock --level --recipient --identity --recover --no-recovery --pcr --role --label --no-tpm --passphrase-fd --new-passphrase-fd --entry-passphrase-fd --input --output --backup --table --flat --json --replace --yes --all --mlock --mlock=false --help"
	local pw_opts="$cred_opts --username --url --password-fd --multiline --file --full --only --field --clip --length --no-symbols"
	local serve_opts="-vault -password-vault -unlock -uv -uv-strict -consent -uv-grace -default-level -mlock -mlock=false -auto-approve -passphrase-fd -v -secrets -secrets=false -broker -broker-socket -broker-user -no-uhid -h"
	local sync_opts="--dir --remote --branch --identity --message --pull-only --no-push --dry-run --mlock --mlock=false --help"
	local opts="-vault -password-vault -unlock -rekey -uv -uv-strict -consent -uv-grace -default-level
		-mlock -mlock=false -list -forget -auto-approve
		-passphrase-fd -new-passphrase-fd -tpm-selftest -v -secrets -secrets=false -broker -broker-socket -broker-user -no-uhid -version -h"

	case "$prev" in
	-vault|--vault|--input|--output|--backup)
		mapfile -t COMPREPLY < <(compgen -f -- "$cur")
		return
		;;
	-unlock|--unlock|-rekey)
		mapfile -t COMPREPLY < <(compgen -W "$modes" -- "$cur")
		return
		;;
	-uv)
		mapfile -t COMPREPLY < <(compgen -W "$uv" -- "$cur")
		return
		;;
	-consent)
		mapfile -t COMPREPLY < <(compgen -W "$consent" -- "$cur")
		return
		;;
	-uv-grace)
		mapfile -t COMPREPLY < <(compgen -W "0 5s 10s" -- "$cur")
		return
		;;
	-passphrase-fd|--passphrase-fd|-new-passphrase-fd|--new-passphrase-fd|--password-fd)
		mapfile -t COMPREPLY < <(compgen -W "0" -- "$cur")
		return
		;;
	-forget)
		return
		;;
	esac

	if [[ "$COMP_CWORD" -eq 1 ]]; then
		if [[ "$cur" == -* ]]; then
			mapfile -t COMPREPLY < <(compgen -W "$opts" -- "$cur")
		else
			mapfile -t COMPREPLY < <(compgen -W "$top" -- "$cur")
		fi
		return
	fi

	case "$cmd" in
	password|pw|passkey|pk)
		if [[ "$COMP_CWORD" -eq 2 ]]; then
			if [[ "$cmd" == "password" || "$cmd" == "pw" ]]; then
				mapfile -t COMPREPLY < <(compgen -W "$pw_actions --help" -- "$cur")
			else
				mapfile -t COMPREPLY < <(compgen -W "$actions --help" -- "$cur")
			fi
			return
		fi
		if [[ "$sub" == "rekey" && "$cur" != -* ]]; then
			mapfile -t COMPREPLY < <(compgen -W "$modes" -- "$cur")
			return
		fi
		if [[ "$cmd" == "password" || "$cmd" == "pw" ]]; then
			mapfile -t COMPREPLY < <(compgen -W "$pw_opts" -- "$cur")
		else
			mapfile -t COMPREPLY < <(compgen -W "$cred_opts" -- "$cur")
		fi
		return
		;;
	serve)
		mapfile -t COMPREPLY < <(compgen -W "$serve_opts" -- "$cur")
		return
		;;
	sync)
		mapfile -t COMPREPLY < <(compgen -W "$sync_opts" -- "$cur")
		return
		;;
	esac

	mapfile -t COMPREPLY < <(compgen -W "$opts" -- "$cur")
}

complete -F _besa besa
