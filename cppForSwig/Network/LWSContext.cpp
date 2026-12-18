////////////////////////////////////////////////////////////////////////////////
//                                                                            //
//  Copyright (C) 2026, goatpig                                               //
//  Distributed under the MIT license                                         //
//  See LICENSE-MIT or https://opensource.org/licenses/MIT                    //
//                                                                            //
////////////////////////////////////////////////////////////////////////////////

#include "LWSContext.h"
#include "libwebsockets.h"

std::mutex Armory::Network::lwsContextMutex;

///////////////////////////////////////////////////////////////////////////////
struct lws_context* Armory::Network::createLwsContext(
   struct lws_context_creation_info& info, struct lws_log_cx& logCx)
{
   //log what lws' global log context logs
   logCx = {};
   logCx.u.emit = lwsl_emit_stderr;
   for (int i=0; i<LLL_COUNT; i++) {
      if (lwsl_visible(1 << i)) {
         logCx.lll_flags |= 1U << i;
      }
   }
   info.log_cx = &logCx;

   std::unique_lock<std::mutex> lock(lwsContextMutex);
   return lws_create_context(&info);
}

///////////////////////////////////////////////////////////////////////////////
void Armory::Network::destroyLwsContext(struct lws_context* context)
{
   std::unique_lock<std::mutex> lock(lwsContextMutex);
   lws_context_destroy(context);
}
