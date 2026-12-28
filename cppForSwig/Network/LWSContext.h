////////////////////////////////////////////////////////////////////////////////
//                                                                            //
//  Copyright (C) 2026, goatpig                                               //
//  Distributed under the MIT license                                         //
//  See LICENSE-MIT or https://opensource.org/licenses/MIT                    //
//                                                                            //
////////////////////////////////////////////////////////////////////////////////

#pragma once

#include <mutex>

struct lws_context;
struct lws_context_creation_info;
struct lws_log_cx;

namespace Armory
{
   namespace Network
   {
      /*
      lws counts the contexts, vhosts and connections bound to a log context
      without a lock, unless it is built with LWS_MAX_SMP > 1. Contexts that
      share one and are serviced by different threads lose updates to that
      count, and an lws build with asserts aborts when a release finds it at
      zero. Each context gets a log context of its own, so threads servicing
      different contexts never share a count.
      lws binds the vhosts it creates for itself, such as the system vhost of
      every context, to its global log context regardless, so contexts are
      created and destroyed under lwsContextMutex. lws runs protocol callbacks
      from lws_create_context and lws_context_destroy, so under that lock:
      they must not create or destroy a context, nor wait on a thread that
      does.
      */
      extern std::mutex lwsContextMutex;

      struct lws_context* createLwsContext(
         struct lws_context_creation_info&, struct lws_log_cx&);
      void destroyLwsContext(struct lws_context*);
   }
}
