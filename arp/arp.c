/*
  Copyright (C) 2010-2023 Free Software Foundation, Inc.

  This file is part of GNU Inetutils.

  GNU Inetutils is free software: you can redistribute it and/or modify
  it under the terms of the GNU General Public License as published by
  the Free Software Foundation, either version 3 of the License, or (at
  your option) any later version.

  GNU Inetutils is distributed in the hope that it will be useful, but
  WITHOUT ANY WARRANTY; without even the implied warranty of
  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
  General Public License for more details.

  You should have received a copy of the GNU General Public License
  along with this program.  If not, see `http://www.gnu.org/licenses/'. */

/* Written by Simon Josefsson.  */

#include <config.h>

#include <stdbool.h>		/* bool */
#include <stdlib.h>		/* exit */
#include <string.h>		/* strcmp, strcpy */
#include <sys/types.h>		/* getaddrinfo */
#include <sys/socket.h>		/* getaddrinfo */
#include <netdb.h>		/* getaddrinfo */
#include <argp.h>		/* argp */

#include "error.h"		/* error */
#include "progname.h"		/* set_program_name */
#include "libinetutils.h"	/* iu_argp_init */

#include "reader.h"		/* arpcache */

static struct cfg
{
  bool altformat;
  int hwtype;
  char *interface;
  bool numeric;
  bool verbose;
} cfg = {
  false, 0, NULL, false, false
};

static int
hwtype_from_string (const char *hwtype)
{
  if (hwtype && strcmp (hwtype, "ether") == 0)
    return ARPHRD_ETHER;

  return -1;
}

static const char *
hwtype_to_string (int type)
{
  switch (type)
    {
    case ARPHRD_ETHER:
      return "ether";

    default:
      break;
    }

  return "unknown";
}

static const char *
flags2string (int flags)
{
  static char flagstr[sizeof ("CMPA!T") + 1];

  strcpy (flagstr, "");

  if (flags & ATF_COM)
    strcat (flagstr, "C");

  if (flags & ATF_PERM)
    strcat (flagstr, "M");

  if (flags & ATF_PUBL)
    strcat (flagstr, "P");

  if (flags & ATF_MAGIC)
    strcat (flagstr, "A");

  if (flags & ATF_DONTPUB)
    strcat (flagstr, "!");

  if (flags & ATF_USETRAILERS)
    strcat (flagstr, "T");

  return flagstr;
}

void
view (struct arpcache *ac, const char *wanthost)
{
  char wantip[NI_MAXHOST];
  bool printed_title = false;
  struct arpcache *tmp;
  size_t nentries = 0;
  size_t nprinted = 0;

  /* Output format emulate Net-Tools arp.c in Debian. */

  if (wanthost)
    {
      struct addrinfo *res, hints = {
	0,
	AF_INET,
	SOCK_STREAM
      };
      int rc;

      rc = getaddrinfo (wanthost, NULL, &hints, &res);
      if (rc != 0)
	error (EXIT_FAILURE, 0, "%s: %s", wanthost, gai_strerror (rc));

      rc = getnameinfo (res->ai_addr, res->ai_addrlen,
			wantip, sizeof (wantip), NULL, 0, NI_NUMERICHOST);
      if (rc != 0)
	error (EXIT_FAILURE, 0, "getnameinfo: %s", gai_strerror (rc));
    }

  for (tmp = ac; tmp; nentries++, tmp = tmp->next)
    {
      char host[NI_MAXHOST];
      char *hostname = NULL;
      char *type;

      if (cfg.interface && strcmp (cfg.interface, tmp->iface) != 0)
	continue;
      if (cfg.hwtype && cfg.hwtype != tmp->type)
	continue;
      if (wanthost && strcmp (wantip, tmp->ip) != 0)
	continue;

      if (!cfg.numeric)
	{
	  struct addrinfo *res, hints = {
	    AI_NUMERICHOST,
	    AF_INET,
	    SOCK_STREAM
	  };
	  int rc;

	  rc = getaddrinfo (tmp->ip, NULL, &hints, &res);
	  if (rc != 0)
	    error (0, 0, "getaddrinfo: %s", gai_strerror (rc));
	  else
	    {
	      rc = getnameinfo (res->ai_addr, res->ai_addrlen,
				host, sizeof (host), NULL, 0, 0);
	      if (rc != 0)
		error (0, 0, "getnameinfo: %s", gai_strerror (rc));
	      else
		hostname = host;
	    }
	}

      if (cfg.altformat)
	{
	  const char *hwaddr = tmp->hwaddr;

	  if (!(tmp->flags & ATF_COM))
	    hwaddr = (tmp->flags & ATF_PUBL) ? "<from_interface>"
	      : "<incomplete>";

	  printf ("%s (%s) at %s", hostname ? hostname : "?", tmp->ip,
		  hwaddr);
	  if (tmp->flags & ATF_COM)
	    printf (" [%s]", hwtype_to_string (tmp->type));

	  if (tmp->flags & ATF_NETMASK)
	    printf (" netmask %s", tmp->netmask);

	  if (tmp->flags & ATF_PERM)
	    printf (" PERM");
	  if (tmp->flags & ATF_PUBL)
	    printf (" PUB");
	  if (tmp->flags & ATF_MAGIC)
	    printf (" AUTO");
	  if (tmp->flags & ATF_DONTPUB)
	    printf (" DONTPUB");
	  if (tmp->flags & ATF_USETRAILERS)
	    printf (" TRAIL");

	  printf (" on %s\n", tmp->iface);
	}
      else
	{
	  const char *mask = (tmp->flags & ATF_NETMASK) ? tmp->netmask : "";
	  const char *hwtype = hwtype_to_string (tmp->type);
	  const char *hwaddr = tmp->hwaddr;

	  if (!printed_title)
	    {
	      printf
		("Address                  HWtype  HWaddress           Flags Mask            Iface\n");
	      printed_title = true;
	    }

	  if (!(tmp->flags & ATF_COM) && (tmp->flags & ATF_PUBL))
	    {
	      hwtype = "*";
	      hwaddr = "<from_interface>";
	    }
	  else if (!(tmp->flags & ATF_COM) && !(tmp->flags & ATF_PUBL))
	    {
	      hwtype = "";
	      hwaddr = "(incomplete)";
	    }

	  printf ("%-23.23s  %-8.8s%-20.20s%-6.6s%-15.15s %s\n",
		  hostname ? hostname : tmp->ip,
		  hwtype,
		  hwaddr, flags2string (tmp->flags), mask, tmp->iface);
	}

      nprinted++;
    }

  if (cfg.verbose)
    printf ("Entries: %d\tSkipped: %d\tFound: %d\n",
	    nentries, nentries - nprinted, nprinted);

  if (nprinted == 0 && nentries != 0)
    {
      if (wanthost && !cfg.altformat)
	printf ("%s (%s) -- no entry\n", wanthost, wantip);
      else
	printf ("in %d entries no match found\n", nentries);
    }
}

const char args_doc[] = "[HOST]";
const char doc[] = "Manage Address Resolution Protocol (ARP) cache";

static struct argp_option argp_options[] = {
  {NULL, 'a', NULL, 0,
   "use alternate (BSD) output format"},
  {"hw-type", 'H', "NAME", 0,
   "specify hardware address type (e.g., \"ether\")"},
  {"device", 'i', "NAME", 0,
   "restrict to network interface NAME"},
  {"numeric", 'n', NULL, 0,
   "disable name resolution"},
  {"verbose", 'v', NULL, 0,
   "show more information"},
  {NULL}
};

static error_t
parse_opt (int key, char *arg, struct argp_state *state)
{
  switch (key)
    {
    case 'a':
      cfg.altformat = true;
      break;

    case 'n':
      cfg.numeric = true;
      break;

    case 'H':
      cfg.hwtype = hwtype_from_string (arg);
      if (cfg.hwtype == -1)
	error (EXIT_FAILURE, 0, "unknown hardware address type: %s", arg);
      break;

    case 'i':
      cfg.interface = arg;
      break;

    case 'v':
      cfg.verbose = true;
      break;

    default:
      return ARGP_ERR_UNKNOWN;
    }

  return 0;
}

static struct argp argp = {
  argp_options,
  parse_opt,
  args_doc,
  doc
};

const char *program_authors[] = {
  "Simon Josefsson",
  NULL
};

int
main (int argc, char *argv[])
{
  int index;
  char *buf = NULL;
  const char *host = NULL;

  set_program_name (argv[0]);
  iu_argp_init ("arp", program_authors);
  argp_parse (&argp, argc, argv, 0, &index, NULL);

  argc -= index;
  argv += index;

  if (argc != 0 && argc != 1)
    error (EXIT_FAILURE, 0, "too many arguments");
  if (argc == 1)
    host = argv[0];

  {
    struct arpcache *ac = arpcache_read ();
    view (ac, host);
    arpcache_free (ac);
  }

  exit (0);
}
