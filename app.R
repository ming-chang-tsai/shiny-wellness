library(shiny)
library(httr2)
library(openssl)
library(jsonlite)
library(shinyjs)
library(DT)

# testing
# modifications!!!

# ---- CSIP/Warehouse constants ----
SITE_URL            <- "https://apps.csipacific.ca"
SPORT_ORG_ENDPOINT  <- "/api/registration/organization/"
PROFILE_ENDPOINT    <- "/api/registration/profile/"
WELLNESS_SOURCE_UUID <- Sys.getenv("WELLNESS_SOURCE_UUID")

clear_token <- function() {
  Sys.unsetenv("CSIP_ACCESS_TOKEN")
}

# warehouse client must be sourced AFTER the helpers above
source("warehouse_client.r")

# -------------------------------------------------------------------
# Config from environment
# -------------------------------------------------------------------
# Bridge env vars -> R globals for Warehouse client

csip_client_id     <- Sys.getenv("CSIP_CLIENT_ID")
csip_client_secret <- Sys.getenv("CSIP_CLIENT_SECRET")
csip_auth_url      <- Sys.getenv("CSIP_AUTH_URL")
csip_token_url     <- Sys.getenv("CSIP_TOKEN_URL")
csip_redirect_uri  <- Sys.getenv("CSIP_REDIRECT_URI")
csip_scope         <- Sys.getenv("CSIP_SCOPE", "read write")
csip_userinfo_url  <- Sys.getenv("CSIP_USERINFO_URL")

bad <- character()
if (!grepl("^https?://", csip_auth_url))      bad <- c(bad, "CSIP_AUTH_URL")
if (!grepl("^https?://", csip_token_url))     bad <- c(bad, "CSIP_TOKEN_URL")
if (!grepl("^https?://", csip_redirect_uri))  bad <- c(bad, "CSIP_REDIRECT_URI")
if (length(bad) > 0) stop("Invalid or missing URL env vars: ", paste(bad, collapse = ", "))

message("AUTH_URL: '", csip_auth_url, "'  REDIRECT_URI: '", csip_redirect_uri, "'")

env_dump <- list(
  CSIP_CLIENT_ID          = csip_client_id,
  CSIP_CLIENT_SECRET_SET  = nzchar(csip_client_secret),
  CSIP_AUTH_URL           = csip_auth_url,
  CSIP_TOKEN_URL          = csip_token_url,
  CSIP_REDIRECT_URI       = csip_redirect_uri,
  CSIP_SCOPE              = csip_scope,
  CSIP_USERINFO_URL       = csip_userinfo_url
)
message("CSIP env on startup:")
utils::str(env_dump)

csip_client <- oauth_client(
  id        = csip_client_id,
  token_url = csip_token_url,
  secret    = csip_client_secret
)

# -------------------------------------------------------------------
# Registration API helpers
# -------------------------------------------------------------------

fetch_org_options <- function(token = NULL) {
  # token arg is optional; default to env
  if (is.null(token) || !nzchar(token)) {
    token <- Sys.getenv("CSIP_ACCESS_TOKEN")
  }
  if (!nzchar(token)) {
    stop("fetch_org_options: no CSIP_ACCESS_TOKEN set; user not authenticated?")
  }
  
  url <- paste0(SITE_URL, SPORT_ORG_ENDPOINT)  # "/api/registration/organization/"
  
  req <- httr2::request(url) |>
    httr2::req_headers(
      Authorization = paste("Bearer", token),
      Accept        = "application/json"
    ) |>
    httr2::req_url_query(limit = 1000L)
  
  resp   <- httr2::req_perform(req)
  status <- httr2::resp_status(resp)
  txt    <- httr2::resp_body_string(resp)
  
  if (status >= 400) {
    stop(sprintf("fetch_org_options failed (%s): %s", status, txt))
  }
  
  items <- jsonlite::fromJSON(txt, simplifyVector = FALSE)
  
  if (!is.null(items$results)) {
    rv <- lapply(items$results, function(item) {
      list(
        label = item$name,
        value = item$id
      )
    })
  } else if (is.list(items)) {
    rv <- lapply(items, function(val) {
      list(label = val, value = val)
    })
  } else {
    rv <- list()
  }
  
  rv
}

fetch_profiles_api <- function(token = NULL, filters = list()) {
  if (is.null(token) || !nzchar(token)) {
    token <- Sys.getenv("CSIP_ACCESS_TOKEN")
  }
  if (!nzchar(token)) {
    stop("fetch_profiles_api: no CSIP_ACCESS_TOKEN set; user not authenticated?")
  }
  
  url    <- paste0(SITE_URL, PROFILE_ENDPOINT)  # "/api/registration/profile/"
  params <- c(filters, list(limit = 100L, offset = 0L))
  all    <- list()
  
  repeat {
    req <- httr2::request(url) |>
      httr2::req_headers(
        Authorization = paste("Bearer", token),
        Accept        = "application/json"
      )
    
    if (!is.null(params)) {
      req <- do.call(httr2::req_url_query, c(list(req), params))
    }
    
    resp   <- httr2::req_perform(req)
    status <- httr2::resp_status(resp)
    txt    <- httr2::resp_body_string(resp)
    
    if (status >= 400) {
      stop(sprintf("fetch_profiles_api failed (%s): %s", status, txt))
    }
    
    payload <- jsonlite::fromJSON(txt, simplifyVector = FALSE)
    all     <- c(all, payload$results %||% list())
    
    url    <- payload$`next`
    params <- NULL  # `next` already has query params
    if (is.null(url) || !nzchar(url)) break
  }
  
  all
}

fetch_profile_api <- function(token = NULL, profile_id) {
  if (is.null(token) || !nzchar(token)) {
    token <- Sys.getenv("CSIP_ACCESS_TOKEN")
  }
  if (!nzchar(token)) {
    stop("fetch_profile_api: no CSIP_ACCESS_TOKEN set; user not authenticated?")
  }
  
  path <- sprintf("%s%s", PROFILE_ENDPOINT, profile_id)  # "/api/registration/profile/{id}"
  url  <- paste0(SITE_URL, path)
  
  req <- httr2::request(url) |>
    httr2::req_headers(
      Authorization = paste("Bearer", token),
      Accept        = "application/json"
    )
  
  resp   <- httr2::req_perform(req)
  status <- httr2::resp_status(resp)
  txt    <- httr2::resp_body_string(resp)
  
  if (status >= 400) {
    stop(sprintf("fetch_profile_api failed (%s): %s", status, txt))
  }
  
  jsonlite::fromJSON(txt, simplifyVector = FALSE)
}


# -------------------------------------------------------------------
# PKCE helpers
# -------------------------------------------------------------------

`%||%` <- function(a, b) if (!is.null(a)) a else b

pkce_generate_verifier <- function(length = 64) {
  chars <- c(letters, LETTERS, 0:9, "-", ".", "_", "~")
  paste0(sample(chars, length, replace = TRUE), collapse = "")
}

pkce_base64url <- function(raw_bytes) {
  b64 <- base64_encode(raw_bytes)
  b64 <- gsub("+", "-", b64, fixed = TRUE)
  b64 <- gsub("/", "_", b64, fixed = TRUE)
  sub("=+$", "", b64)
}

pkce_base64url_decode <- function(x) {
  x <- gsub("-", "+", x, fixed = TRUE)
  x <- gsub("_", "/", x, fixed = TRUE)
  padding <- 4 - (nchar(x) %% 4)
  if (padding < 4) x <- paste0(x, strrep("=", padding))
  openssl::base64_decode(x)
}

pkce_make <- function() {
  verifier  <- pkce_generate_verifier()
  challenge <- pkce_base64url(sha256(charToRaw(verifier)))
  list(
    verifier  = verifier,
    method    = "S256",
    challenge = challenge
  )
}

pkce_state_encode <- function(verifier) {
  payload <- toJSON(
    list(
      v = verifier,
      r = as.integer(runif(1, 1, 1e9))
    ),
    auto_unbox = TRUE
  )
  pkce_base64url(charToRaw(payload))
}

pkce_state_decode <- function(state) {
  raw <- pkce_base64url_decode(state)
  fromJSON(rawToChar(raw))
}

# -------------------------------------------------------------------
# Token exchange
# -------------------------------------------------------------------

exchange_code_for_token <- function(code, code_verifier = NULL) {
  req <- request(csip_token_url) |>
    req_auth_basic(csip_client_id, csip_client_secret) |>
    req_body_form(
      grant_type    = "authorization_code",
      code          = code,
      redirect_uri  = csip_redirect_uri,
      code_verifier = code_verifier
    ) |>
    req_error(is_error = function(resp) FALSE)  # don't throw on HTTP errors
  
  resp     <- req_perform(req)
  status   <- resp_status(resp)
  body_txt <- resp_body_string(resp)
  body <- tryCatch(
    fromJSON(body_txt, simplifyVector = TRUE),
    error = function(e) list(raw = body_txt)
  )
  
  if (status >= 200 && status < 300) {
    body
  } else {
    list(
      error   = "token_exchange_http_error",
      status  = status,
      payload = body
    )
  }
}

# -------------------------------------------------------------------
# Navbar, footer, profile card, tabs (from your dashboard code)
# -------------------------------------------------------------------

navbar_ui <- function() {
  tags$nav(
    class = "navbar navbar-expand-lg navbar-dark bg-dark px-3",
    tags$div(
      class = "container-fluid",
      tags$a(
        class = "navbar-brand d-flex align-items-center",
        href = "#",
        tags$img(
          src = "csi-pacific-logo-reverse.png",
          height = "40px",
          style = "margin-right: 8px;"
        ),
        tags$span(class = "h5 mb-0", "CSIP Apps – Wellness Demo")
      )
    )
  )
}

footer_ui <- function() {
  tags$footer(
    id = "footer",
    class = "mt-4 bg-dark text-white border-top border-light fixed-bottom",
    tags$div(
      class = "d-flex flex-wrap justify-content-between align-items-center py-3 container",
      tags$p("© 2025 CSI Pacific", class = "col-md-4 mb-0"),
      tags$ul(class = "nav col-md-4 justify-content-end")
    )
  )
}

profile_build_label <- function(p) {
  person <- p$person %||% list()
  first  <- person$first_name %||% ""
  last   <- person$last_name  %||% ""
  label  <- trimws(paste(first, last))
  if (!nzchar(label)) label <- paste("Profile", p$id %||% "")
  label
}

profile_extract_card_info <- function(p) {
  person <- p$person %||% list()
  first  <- person$first_name %||% ""
  last   <- person$last_name  %||% ""
  name   <- trimws(paste(first, last))
  if (!nzchar(name)) name <- "-"
  
  role <- "-"
  if (!is.null(p$current_nomination) &&
      !is.null(p$current_nomination$role) &&
      !is.null(p$current_nomination$role$verbose_name)) {
    role <- p$current_nomination$role$verbose_name
  }
  
  org <- "-"
  if (!is.null(p$current_nomination) &&
      !is.null(p$current_nomination$organization) &&
      !is.null(p$current_nomination$organization$name)) {
    org <- p$current_nomination$organization$name
  }
  
  list(
    name = name,
    role = role,
    organization = org
  )
}

profile_initials <- function(name) {
  parts <- strsplit(name %||% "", "\\s+")[[1]]
  parts <- parts[nzchar(parts)]
  if (length(parts) == 0) return("?")
  paste0(toupper(substr(parts, 1, 1)))[1:min(2, length(parts))] |>
    paste(collapse = "")
}

profile_card_ui <- function(id) {
  ns <- NS(id)
  uiOutput(ns("card"))
}

profile_card_server <- function(id, selected_profile_info) {
  moduleServer(id, function(input, output, session) {
    output$card <- renderUI({
      info <- selected_profile_info()
      if (is.null(info)) {
        return(div(class = "card shadow-sm border-0 p-3", "No profile selected."))
      }
      initials <- profile_initials(info$name)
      
      div(
        class = "card shadow-sm border-0",
        style = "max-width: 560px;",
        div(
          class = "row g-0 align-items-center",
          div(
            class = "col-auto p-3",
            div(
              initials,
              class = "d-flex align-items-center justify-content-center fw-semibold",
              style = paste(
                "width:64px;height:64px;border-radius:50%;",
                "background:#0d6efd;color:white;font-size:1.1rem;letter-spacing:0.02em;"
              )
            )
          ),
          div(
            class = "col ps-0",
            div(
              class = "card-body py-3",
              div(
                class = "d-flex flex-column flex-sm-row align-items-start align-items-sm-center gap-2",
                h5(class = "mb-1", info$name),
                span(class = "badge bg-secondary ms-0 ms-sm-2", info$role)
              ),
              div(
                class = "text-muted mt-1 d-flex align-items-center",
                tags$i(class = "bi bi-building me-2"),
                span(info$organization)
              )
            )
          )
        )
      )
    })
  })
}

entry_tab_ui <- function() {
  fluidRow(
    column(
      width = 4,
      h3("Wellness Survey"),
      div(
        class = "mb-3",
        strong("Filters"),
        br(),
        tags$label("Organization"),
        uiOutput("entry_org_select"),
        br(),
        tags$label("Profile"),
        uiOutput("entry_profile_select")
      ),
      div(
        id = "entry_alert",
        class = "alert alert-info d-block",
        "Use the filters to select target athlete."
      )
    ),
    column(
      width = 8,
      h4("Profile"),
      profile_card_ui("entry_profile_card"),
      br(),
      h4("Survey"),
      div(
        class = "card shadow-sm border-0",
        div(
          class = "card-header",
          h5(class = "mb-0", "Daily Wellness Survey")
        ),
        div(
          class = "card-body pt-3",
          fluidRow(
            column(
              6,
              div(
                class = "mb-3",
                tags$label("Survey date"),
                dateInput(
                  "entry_date",
                  label = NULL,
                  value = Sys.Date(),
                  format = "yyyy-mm-dd"
                )
              )
            )
          ),
          fluidRow(
            column(
              12,
              div(
                class = "mb-4",
                tags$label("Mood (1–5: 1=very poor, 5=very good)"),
                sliderInput(
                  "entry_mood",
                  label = NULL,
                  min   = 1,
                  max   = 5,
                  step  = 1,
                  value = 3,
                  ticks = TRUE
                )
              )
            )
          ),
          fluidRow(
            column(
              12,
              div(
                class = "mb-4",
                tags$label("Fatigue (0–10: 0=none, 10=extreme)"),
                sliderInput(
                  "entry_fatigue",
                  label = NULL,
                  min   = 0,
                  max   = 10,
                  step  = 1,
                  value = 3,
                  ticks = TRUE
                )
              )
            )
          ),
          fluidRow(
            column(
              6,
              div(
                class = "mb-3",
                tags$label("Sleep hours (0–24)"),
                numericInput(
                  "entry_sleep_hours",
                  label = NULL,
                  value = 7.5,
                  min   = 0,
                  max   = 24,
                  step  = 0.25
                )
              )
            )
          ),
          fluidRow(
            column(
              12,
              div(
                class = "mb-3",
                tags$label("Notes (optional, max 500 chars)"),
                textAreaInput(
                  "entry_notes",
                  label = NULL,
                  value = "",
                  rows  = 4,
                  width = "100%"
                )
              )
            )
          ),
          fluidRow(
            class = "g-2 align-items-center",
            column(
              width = 3,
              actionButton(
                "entry_submit",
                label = "Submit",
                class = "btn btn-primary"
              )
            ),
            column(
              width = 9,
              div(id = "entry_feedback", class = "text-muted")
            )
          )
        )
      ),
      br(),
      h4("Submission status"),
      verbatimTextOutput("entry_submit_status")
    )
  )
}

report_tab_ui <- function() {
  fluidPage(
    h3("Warehouse Data Records – Report"),
    fluidRow(
      column(
        width = 3,
        tags$label("From date"),
        dateInput(
          "report_from",
          label = NULL,
          value = Sys.Date() - 7,
          format = "yyyy-mm-dd"
        )
      ),
      column(
        width = 3,
        tags$label("To date"),
        dateInput(
          "report_to",
          label = NULL,
          value = Sys.Date(),
          format = "yyyy-mm-dd"
        )
      ),
      column(
        width = 3,
        br(),
        actionButton("report_refresh", "Refresh", class = "btn btn-secondary")
      )
    ),
    br(),
    textOutput("report_status"),
    br(),
    DTOutput("report_table")
  )
}

flatten_record <- function(rec) {
  data <- rec$data %||% list()
  
  record_identifier <- rec$uuid %||% rec$id
  subject           <- rec$subject
  subject_label     <- "-"
  if (!is.null(subject)) {
    fn <- subject$first_name %||% ""
    ln <- subject$last_name  %||% ""
    subject_label <- trimws(paste(fn, ln))
    if (!nzchar(subject_label)) subject_label <- "-"
  }
  
  list(
    id             = record_identifier,
    dataset_uuid   = rec$dataset_uuid %||% NA,
    profile        = subject_label,
    created_at     = rec$created_at %||% NA,
    updated_at     = rec$updated_at %||% NA,
    date           = data$date %||% NA,
    mood           = data$mood %||% NA,
    fatigue        = data$fatigue %||% NA,
    sleep_hours    = data$sleep_hours %||% NA,
    notes          = data$notes %||% NA,
    profile_id     = data$profile_id %||% NA,
    participant_id = data$participant_id %||% NA
  )
}

# -------------------------------------------------------------------
# Overall UI (no csip_oauth_ui; we handle auth ourselves)
# -------------------------------------------------------------------

ui <- tagList(
  tags$head(
    tags$script(HTML(
      "
      Shiny.addCustomMessageHandler('csip_redirect', function(url) {
        if (url && typeof url === 'string') {
          window.top.location.href = url;
        }
      });
      "
    ))
  ),
  navbar_ui(),
  fluidPage(
    useShinyjs(),
    style = "padding-bottom: 80px;",
    uiOutput("auth_status"),   # Signed in as X Y + Logout or redirect text
    br(),
    tabsetPanel(
      id = "page",
      tabPanel("Entry",  entry_tab_ui()),
      tabPanel("Report", report_tab_ui())
    )
  ),
  footer_ui()
)

# -------------------------------------------------------------------
# Server
# -------------------------------------------------------------------

server <- function(input, output, session) {
  user_token <- reactiveVal(NULL)
  userinfo   <- reactiveVal(NULL)
  
  # org / profile state
  org_options_rv      <- reactiveVal(NULL)
  profiles_rv         <- reactiveVal(NULL)
  selected_profile_rv <- reactiveVal(NULL)
  
  # Warehouse client (uses global CSIP_ACCESS_TOKEN)
  wc <- new_warehouse_client()  
  # ---------------- CSI OAuth2 PKCE flow ----------------
  
  observe({
    query <- parseQueryString(session$clientData$url_search)
    code  <- query$code
    state <- query$state
    err   <- query$error
    err_desc <- query$error_description
    
    message("DEBUG query: ", session$clientData$url_search)
    
    if (!is.null(err)) {
      message("AUTH ERROR from provider: ", err, " - ", err_desc)
      user_token(list(error = err, error_description = err_desc))
      clear_token()
      return()
    }
    
    # 1) No code + no token -> redirect to CSI
    if (is.null(code) && is.null(user_token())) {
      pk <- pkce_make()
      st <- pkce_state_encode(pk$verifier)
      
      auth_url <- oauth_flow_auth_code_url(
        client       = csip_client,
        auth_url     = csip_auth_url,
        redirect_uri = csip_redirect_uri,
        scope        = csip_scope,
        auth_params  = list(
          code_challenge        = pk$challenge,
          code_challenge_method = pk$method,
          state                 = st
        )
      )
      
      message("DEBUG login_url: ", auth_url)
      session$sendCustomMessage("csip_redirect", auth_url)
      return()
    }
    
    # 2) Have code but no token yet -> exchange
    if (!is.null(code) && is.null(user_token())) {
      verifier <- NULL
      if (!is.null(state)) {
        decoded <- pkce_state_decode(state)
        verifier <- decoded$v
      }
      token <- exchange_code_for_token(code, code_verifier = verifier)
      message("DEBUG token payload:"); utils::str(token)
      user_token(token)
    }
  })
  
  # Load /me and update global access token when we get a token
  observeEvent(user_token(), {
    tok <- user_token()
    
    # Clear any old token
    Sys.unsetenv("CSIP_ACCESS_TOKEN")
    
    # Bail if token exchange failed
    if (is.null(tok) || !is.null(tok$error)) {
      return()
    }
    
    access_token <- tok$access_token
    if (is.null(access_token) || !nzchar(access_token)) return()
    
    # 1) Make token available globally (Warehouse + helpers)
    Sys.setenv(CSIP_ACCESS_TOKEN = access_token)
    
    # 2) Load /me for first_name / last_name (for header)
    if (!is.null(csip_userinfo_url) && nzchar(csip_userinfo_url)) {
      req <- request(csip_userinfo_url) |>
        req_auth_bearer_token(access_token)
      resp  <- req_perform(req)
      ui_me <- resp_body_json(resp, simplifyVector = TRUE)
      userinfo(ui_me)
    }
    
    # 3) Load organization list *here* (no separate observer)
    org_opts <- tryCatch(
      fetch_org_options(access_token),  # pass explicit token, no race
      error = function(e) {
        showNotification(
          paste("Error loading organizations:", conditionMessage(e)),
          type = "error"
        )
        NULL
      }
    )
    org_options_rv(org_opts)
  })
  
  # Auth status UI: first/last name + logout
  output$auth_status <- renderUI({
    tok <- user_token()
    
    if (is.null(tok)) {
      return(tags$p("Redirecting to CSI Pacific for authentication…"))
    }
    
    if (!is.null(tok$error)) {
      return(tagList(
        tags$p("Authentication error (see logs).")
      ))
    }
    
    ui_me <- userinfo()
    name_text <- if (!is.null(ui_me$first_name) && !is.null(ui_me$last_name)) {
      sprintf("Signed in as %s %s", ui_me$first_name, ui_me$last_name)
    } else {
      "Signed in"
    }
    
    tagList(
      tags$p(name_text),
      actionButton("logout", "Log out")
    )
  })
  
  observeEvent(input$logout, {
    user_token(NULL)
    userinfo(NULL)
    clear_token()
    session$reload()
  })
  
  # ---------------- Entry: org + profiles + profile card ----------------

  output$entry_org_select <- renderUI({
    opts <- org_options_rv()
    if (is.null(opts)) {
      return(selectInput("entry_org", label = NULL, choices = c("Loading..." = "")))
    }
    if (length(opts) == 0) {
      return(selectInput("entry_org", label = NULL, choices = c("No organizations found" = "")))
    }
    
    choices <- setNames(
      sapply(opts, `[[`, "value"),
      sapply(opts, `[[`, "label")
    )
    
    selectInput("entry_org", label = NULL, choices = c("Select org..." = "", choices))
  })
  
  observeEvent(input$entry_org, {
    org_id <- input$entry_org
    if (!nzchar(org_id)) {
      profiles_rv(NULL)
      return()
    }
    
    token <- Sys.getenv("CSIP_ACCESS_TOKEN")
    if (!nzchar(token)) return()
    
    prof_list <- tryCatch(
      fetch_profiles_api(token, filters = list(sport_org_id = org_id)),
      error = function(e) {
        showNotification(
          paste("Error loading profiles:", conditionMessage(e)),
          type = "error"
        )
        NULL
      }
    )
    
    profiles_rv(prof_list)
  })
  
  output$entry_profile_select <- renderUI({
    profs <- profiles_rv()
    if (is.null(profs)) {
      return(selectInput("entry_profile", label = NULL, choices = c("Select org first" = "")))
    }
    if (length(profs) == 0) {
      return(selectInput("entry_profile", label = NULL, choices = c("No profiles found" = "")))
    }
    
    ids <- sapply(profs, function(p) as.character(p$id %||% NA))
    lbl <- sapply(profs, profile_build_label)
    
    selectInput(
      "entry_profile",
      label   = NULL,
      choices = setNames(c("", ids), c("Select profile...", lbl)),
      selected = ""
    )
  })
  
  observeEvent(input$entry_profile, {
    prof_id <- input$entry_profile
    if (!nzchar(prof_id)) {
      selected_profile_rv(NULL)
      return()
    }
    
    token <- Sys.getenv("CSIP_ACCESS_TOKEN")
    if (!nzchar(token)) return()
    
    p <- tryCatch(
      fetch_profile_api(token, prof_id),
      error = function(e) {
        showNotification(
          paste("Error loading profile:", conditionMessage(e)),
          type = "error"
        )
        NULL
      }
    )
    
    if (!is.null(p)) {
      selected_profile_rv(profile_extract_card_info(p))
      shinyjs::runjs("document.getElementById('entry_alert').className='alert alert-info d-none';")
    }
  }, ignoreInit = TRUE)
  
  profile_card_server("entry_profile_card", selected_profile_info = selected_profile_rv)
  
  # ---------------- Entry: submit survey to Warehouse ----------------
  
  output$entry_submit_status <- renderText("")
  
  observeEvent(input$entry_submit, {
    prof_id <- input$entry_profile
    if (!nzchar(prof_id)) {
      output$entry_submit_status <- renderText("Missing profile.")
      return()
    }
    
    token <- Sys.getenv("CSIP_ACCESS_TOKEN")
    if (!nzchar(token)) {
      output$entry_submit_status <- renderText("Not authenticated. Please reload to log in.")
      return()
    }
    
    if (is.null(WELLNESS_SOURCE_UUID) || !nzchar(WELLNESS_SOURCE_UUID)) {
      output$entry_submit_status <- renderText("WELLNESS_SOURCE_UUID is not set.")
      return()
    }
    
    record <- list(
      date           = as.character(input$entry_date),
      mood           = as.integer(input$entry_mood),
      fatigue        = as.integer(input$entry_fatigue),
      sleep_hours    = as.numeric(input$entry_sleep_hours),
      notes          = if (nzchar(input$entry_notes %||% "")) input$entry_notes else NULL,
      profile_id     = as.integer(prof_id),
      participant_id = as.character(prof_id)
    )
    record <- record[!vapply(record, is.null, logical(1))]
    
    result <- tryCatch(
      wc$ingest_raw(
        source_uuid   = WELLNESS_SOURCE_UUID,
        records       = list(record),
        subject_field = "profile_id"
      ),
      error = function(e) e
    )
    
    if (inherits(result, "error") || inherits(result, "WarehouseClientError")) {
      output$entry_submit_status <- renderText(
        paste("Error submitting record:", conditionMessage(result))
      )
    } else {
      msg <- paste0(
        "Submitted ", result$created,
        " row(s). Dataset UUID: ", result$dataset$uuid
      )
      output$entry_submit_status <- renderText(msg)
    }
  })
  
  # ---------------- Report: Warehouse records ----------------
  
  output$report_status <- renderText("")
  output$report_table  <- renderDT(datatable(data.frame()))
  
  observeEvent(input$report_refresh, {
    if (!nzchar(WELLNESS_SOURCE_UUID %||% "")) {
      output$report_status <- renderText("No datasource configured (WELLNESS_SOURCE_UUID).")
      output$report_table  <- renderDT(DT::datatable(data.frame()))
      return()
    }
    
    from <- input$report_from
    to   <- input$report_to
    if (is.null(from) || is.null(to)) {
      output$report_status <- renderText("Choose both From and To dates.")
      output$report_table  <- renderDT(DT::datatable(data.frame()))
      return()
    }
    
    token <- Sys.getenv("CSIP_ACCESS_TOKEN")
    if (!nzchar(token)) {
      output$report_status <- renderText("Not authenticated. Please reload to log in.")
      output$report_table  <- renderDT(DT::datatable(data.frame()))
      return()
    }
    
    records <- tryCatch(
      wc$list_records(
        source_uuid       = WELLNESS_SOURCE_UUID,
        collected_after   = as.character(from),
        collected_before  = as.character(to),
        page_size         = 100
      ),
      error = function(e) e
    )
    
    if (inherits(records, "error") || inherits(records, "WarehouseClientError")) {
      output$report_status <- renderText(
        paste("Error querying records:", conditionMessage(records))
      )
      output$report_table  <- renderDT(DT::datatable(data.frame()))
      return()
    }
    
    rows <- lapply(records, flatten_record)
    if (length(rows) == 0) {
      output$report_status <- renderText("Loaded 0 records.")
      output$report_table  <- renderDT(DT::datatable(data.frame()))
      return()
    }
    
    df <- do.call(rbind.data.frame, rows)
    if ("date" %in% names(df)) {
      df <- df[order(df$date, df$created_at), , drop = FALSE]
    }
    
    output$report_status <- renderText(sprintf("Loaded %d records.", nrow(df)))
    output$report_table  <- renderDT(
      datatable(df, options = list(pageLength = 25), rownames = FALSE)
    )
  }, ignoreInit = FALSE)
}

shinyApp(ui, server)
